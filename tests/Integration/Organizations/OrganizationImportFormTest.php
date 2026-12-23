<?php

namespace Tests\Integration\Organizations;

use App\Mail\OrganizationInvitation;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Storage;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class OrganizationImportFormTest extends IntegrationTestCase
{
    private Organization $organization;

    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        Mail::fake();
        $this->organization = $this->createOrganization();
        $this->owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
    }

    #[Test]
    #[TestWith([false])]
    #[TestWith([true])]
    public function it_takes_the_flags_as_text(bool $nested): void
    {
        User::factory()->create(['organization_id' => $this->organization->id, 'email' => 'old@example.org', 'name' => 'Old']);
        $flags = ['send_invitations' => 'true', 'update_existing' => 'true', 'skip_duplicates' => 'false', 'default_role' => 'User'];

        $this->import("email,name,password\nold@example.org,New,\nfresh@example.org,Fresh,\n", $nested ? ['options' => $flags] : $flags)
            ->assertCreated()
            ->assertJsonPath('data.summary.successful', 2);

        $this->assertDatabaseHas('users', ['email' => 'old@example.org', 'name' => 'New']);
        Mail::assertQueued(OrganizationInvitation::class, fn (OrganizationInvitation $mail): bool => $mail->hasTo('fresh@example.org'));
    }

    #[Test]
    public function it_takes_false_as_text(): void
    {
        User::factory()->create(['organization_id' => $this->organization->id, 'email' => 'old@example.org', 'name' => 'Old']);

        $this->import("email,name,password\nold@example.org,New,\n", ['update_existing' => 'false', 'send_invitations' => 'false', 'default_role' => 'User'])
            ->assertCreated()
            ->assertJsonPath('data.summary.successful', 0);

        $this->assertDatabaseHas('users', ['email' => 'old@example.org', 'name' => 'Old']);
    }

    #[Test]
    public function it_refuses_a_flag_that_is_neither_true_nor_false(): void
    {
        $this->import("email,name\nold@example.org,New\n", ['update_existing' => 'maybe', 'options' => ['send_invitations' => 'maybe']])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['update_existing', 'options.send_invitations']);
    }

    #[Test]
    public function it_takes_a_csv_file_that_is_detected_as_plain_text(): void
    {
        $csv = "email,name,password,role\nann@example.org,Ann,Password123!,User\nbob@example.org,Bob\n";

        $this->import($csv, [], 'text/plain')->assertCreated();

        $this->assertDatabaseHas('users', ['email' => 'ann@example.org', 'organization_id' => $this->organization->id]);
    }

    #[Test]
    public function it_refuses_plain_text_that_is_not_named_csv(): void
    {
        $this->import("just some words\n", [], 'text/plain', 'users.txt')
            ->assertUnprocessable()
            ->assertJsonValidationErrors('file');
    }

    #[Test]
    #[TestWith(["just some words\n", 'text/plain'])]
    #[TestWith(["email,name\nann@example.org,Ann\n", 'text/csv'])]
    public function it_refuses_text_that_is_named_like_an_excel_file(string $content, string $type): void
    {
        $this->import($content, [], $type, 'users.xlsx')
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['file' => 'The file is not an Excel file.']);
    }

    /**
     * @param  array<string, mixed>  $fields
     */
    private function import(string $content, array $fields = [], string $detectedType = 'text/csv', string $name = 'users.csv'): TestResponse
    {
        $path = (string) tempnam(sys_get_temp_dir(), 'import');
        $this->beforeApplicationDestroyed(fn () => unlink($path));
        file_put_contents($path, $content);
        $file = new UploadedFile($path, $name, test: true);
        $this->assertSame($detectedType, $file->getMimeType());

        return $this->actingAs($this->owner, 'api')->post(
            "/api/v1/organizations/{$this->organization->id}/bulk/import-users",
            ['file' => $file, ...$fields],
            ['Accept' => 'application/json'],
        );
    }
}
