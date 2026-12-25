<?php

namespace Tests\Integration\Organizations;

use App\Mail\OrganizationInvitation;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Hash;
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

    #[Test]
    #[TestWith(['[{"Email": "ann@example.org", "name": "Ann", "password": "Password123!", "role": "Auditor"}, {"email": "wrong", "name": "Bob"}]'])]
    #[TestWith(['{"users": [{"email": "ann@example.org", "name": "Ann", "password": "Password123!", "role": "Auditor"}, {"email": "wrong", "name": "Bob"}]}'])]
    public function it_reads_a_json_file(string $json): void
    {
        $this->import($json, [], 'application/json', 'users.json')
            ->assertCreated()
            ->assertJsonPath('data.summary.successful', 1)
            ->assertJsonPath('data.failed.0.row.email', 'wrong');

        $ann = User::where('email', 'ann@example.org')->sole();
        $this->assertCount(1, $this->assignedRolesNamed($ann, 'Auditor'));
        $this->assertTrue(Hash::check('Password123!', $ann->password));
    }

    #[Test]
    #[TestWith(['{"users": [', 'text/plain'])]
    #[TestWith(['"text"', 'text/plain'])]
    #[TestWith(['{"users": "ann@example.org"}', 'application/json'])]
    #[TestWith(['{"email": "ann@example.org", "name": "Ann"}', 'application/json'])]
    public function it_explains_a_json_file_it_cannot_read(string $json, string $type): void
    {
        $this->import($json, [], $type, 'users.json')->assertUnprocessable()->assertJsonValidationErrors('file');

        $this->assertSame(1, $this->organization->organizationUsers()->count());
    }

    #[Test]
    public function a_file_in_a_western_encoding_is_converted(): void
    {
        $this->import("email,name,password,note\nann@example.org,M\xFCller,Password123!,x\nwrong,Eve,Password123!,Stra\xDFe\n")
            ->assertCreated()
            ->assertJsonPath('data.failed.0.row.note', 'Straße');

        $this->assertDatabaseHas('users', ['email' => 'ann@example.org', 'name' => 'Müller']);
    }

    #[Test]
    public function an_empty_role_in_a_json_file_means_the_default_role(): void
    {
        $this->import('[{"email": "ann@example.org", "name": "Ann", "password": "Password123!", "role": ""}]', ['default_role' => 'Auditor'], 'application/json', 'users.json')
            ->assertCreated();

        $this->assertCount(1, $this->assignedRolesNamed(User::where('email', 'ann@example.org')->sole(), 'Auditor'));
    }

    #[Test]
    #[TestWith(['Support'])]
    #[TestWith(['support'])]
    public function a_role_that_differs_only_in_case_from_another_is_the_one_that_was_named(string $named): void
    {
        foreach (['support', 'Support'] as $name) {
            $this->organization->roles()->create(['name' => $name, 'guard_name' => 'web']);
        }

        $this->import("email,name,password,role\nann@example.org,Ann,Password123!,{$named}\n")->assertCreated();

        $this->assertCount(1, $this->assignedRolesNamed(User::where('email', 'ann@example.org')->sole(), $named));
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
