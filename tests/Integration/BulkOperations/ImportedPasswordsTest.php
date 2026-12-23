<?php

namespace Tests\Integration\BulkOperations;

use App\Models\BulkImportJob;
use App\Models\User;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Facades\Validator;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class ImportedPasswordsTest extends IntegrationTestCase
{
    #[Test]
    public function a_refused_row_comes_back_without_its_password(): void
    {
        $owner = $this->createApiOrganizationOwner();
        User::factory()->create(['email' => 'taken@example.com', 'organization_id' => $owner->organization_id]);
        User::factory()->create(['email' => 'deleted@example.com', 'organization_id' => $owner->organization_id])->delete();
        Event::listen('eloquent.created: '.User::class, fn (User $user) => throw_if($user->email === 'broken@example.com', RuntimeException::class));
        $rows = [
            'Email,Name,Password,Role',
            'not-an-email,Ann,Correct-Horse-1,User',
            'role@example.com,Bob,Correct-Horse-1,Unknown Role',
            'taken@example.com,Cid,Correct-Horse-1,User',
            'deleted@example.com,Dan,Correct-Horse-1,User',
            'weak@example.com,Eve,correct-horse,User',
            'broken@example.com,Fay,Correct-Horse-1,User',
        ];

        $response = $this->actingAsApiUserWithToken($owner)->post("/api/v1/organizations/{$owner->organization_id}/bulk/import-users", [
            'file' => UploadedFile::fake()->createWithContent('users.csv', implode("\n", $rows)),
        ], ['Accept' => 'application/json'])->assertCreated();

        $this->assertSame(
            ['not-an-email', 'role@example.com', 'taken@example.com', 'deleted@example.com', 'weak@example.com', 'broken@example.com'],
            $response->json('data.failed.*.row.email'),
        );
        $this->assertSame(['email', 'name', 'role'], array_keys($response->json('data.failed.0.row')));
        $this->assertStringNotContainsStringIgnoringCase('correct-horse', (string) $response->getContent());
    }

    #[Test]
    #[TestWith(['true', true])]
    #[TestWith(['false', false])]
    #[TestWith(['1', true])]
    public function the_import_reads_the_flags_a_form_sends_as_text(string $sent, bool $stored): void
    {
        Storage::fake('local');
        $send = fn (string $flag) => $this->actingAsApiUserWithToken($this->createApiOrganizationOwner())->post('/api/v1/bulk/users/import', [
            'file' => UploadedFile::fake()->createWithContent('users.csv', "email,name\n"),
            'format' => 'csv',
            'skip_invalid' => $flag,
            'update_existing' => $flag,
        ], ['Accept' => 'application/json']);

        $send($sent)->assertCreated();
        $send('maybe')->assertUnprocessable()->assertJsonValidationErrors(['skip_invalid', 'update_existing']);

        $options = BulkImportJob::sole()->options;
        $this->assertSame([$stored, $stored], [$options['skip_invalid'], $options['update_existing']]);
    }

    #[Test]
    #[TestWith(["email,name\nann@example.com,Ann"])]
    #[TestWith(["email,name,password\nann@example.com,Ann,"])]
    #[TestWith(["email,name,password\nann@example.com,Ann,short"])]
    #[TestWith(["email,name,password\nann@example.com,Ann,Correct-Horse-1"])]
    public function the_import_job_neither_asks_for_a_password_nor_uses_one(string $csv): void
    {
        Storage::fake('local');
        Validator::fakeDnsLookups();
        $owner = $this->createApiOrganizationOwner();

        $this->actingAsApiUserWithToken($owner)->post('/api/v1/bulk/users/import', [
            'file' => UploadedFile::fake()->createWithContent('users.csv', $csv),
            'format' => 'csv',
        ], ['Accept' => 'application/json'])->assertCreated();

        $this->assertSame(BulkImportJob::STATUS_COMPLETED, BulkImportJob::sole()->status);
        $user = User::where('email', 'ann@example.com')->sole();
        $this->assertFalse(Hash::check('Correct-Horse-1', $user->password));
    }
}
