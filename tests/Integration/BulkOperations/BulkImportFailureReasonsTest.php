<?php

namespace Tests\Integration\BulkOperations;

use App\Jobs\ProcessBulkImportJob;
use App\Models\BulkImportJob;
use App\Models\Organization;
use App\Models\User;
use App\Services\BulkImport\BulkImportService;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Facades\Validator;
use PhpOffice\PhpSpreadsheet\IOFactory;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class BulkImportFailureReasonsTest extends IntegrationTestCase
{
    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        Validator::fakeDnsLookups();
        $this->organization = Organization::factory()->create();
    }

    #[Test]
    public function it_gives_a_reason_for_every_user_it_could_not_create(): void
    {
        User::factory()->create(['email' => 'taken@example.com']);
        User::factory()->create(['email' => 'deleted@example.com', 'organization_id' => $this->organization->id])->delete();

        $job = $this->import(['fresh@example.com', 'taken@example.com', 'deleted@example.com']);

        $this->assertSame(BulkImportJob::STATUS_COMPLETED_WITH_ERRORS, $job->status);
        $this->assertSame([1, 2, 3], [$job->successful_records, $job->failed_records, $job->processed_records]);
        $this->assertSame([
            'taken@example.com' => ['A user with this email already exists.'],
            'deleted@example.com' => ['This email belongs to a deleted user.'],
        ], array_column(array_map(fn (array $error): array => ['email' => $error['data']['email'], 'errors' => $error['errors']], $job->errors), 'errors', 'email'));
        $this->assertStringNotContainsString('Password123!', (string) json_encode($job->getAttributes()));
        $this->assertStringContainsString('This email belongs to a deleted user.', (string) Storage::get($job->error_file_path));
    }

    #[Test]
    public function it_does_not_repeat_an_unknown_role_in_the_reason(): void
    {
        $job = $this->import([], run: false);
        Storage::put('imports/users.csv', "email,name,password,role\nann@example.com,Ann,Password123!,Shifted-Secret");

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        $this->assertSame([['The role does not exist']], array_column($job->fresh()->errors, 'errors'));
        $this->assertStringNotContainsString('Shifted-Secret', (string) Storage::get($job->fresh()->error_file_path));
        $job->fresh()->forgetRejectedRows();
        $this->assertStringNotContainsString('Shifted-Secret', (string) json_encode($job->fresh()->errors));
    }

    #[Test]
    public function it_imports_every_valid_row_next_to_invalid_ones(): void
    {
        $job = $this->import(['not-an-email', 'also-wrong', 'first@example.com', 'second@example.com', 'third@example.com']);

        $this->assertSame(3, User::where('organization_id', $this->organization->id)->count());
        $this->assertSame([3, 2, 5], [$job->successful_records, $job->failed_records, $job->processed_records]);
        $this->assertStringNotContainsString('Password123!', (string) json_encode($job->getAttributes()));
    }

    #[Test]
    public function an_uneven_row_is_reported_and_does_not_stop_the_others(): void
    {
        $job = $this->import([], run: false);
        Storage::put('imports/users.csv', implode("\n", [
            "\xEF\xBB\xBF\"Email\",name,note",
            'first@example.com,First,x',
            'long@example.com,Doe, Jane,x',
            'short@example.com,Short',
            'padded@example.com,Padded,x,,',
        ]));

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        $this->assertSame([[3, ['The row has more columns than the header']]], array_map(fn (array $error): array => [$error['row'], $error['errors']], $job->fresh()->errors));
        $this->assertEqualsCanonicalizing(
            ['first@example.com', 'short@example.com', 'padded@example.com'],
            User::where('organization_id', $this->organization->id)->pluck('email')->all(),
        );
    }

    #[Test]
    public function a_row_with_shifted_columns_keeps_nothing_but_a_valid_email(): void
    {
        $job = $this->import([], run: false);
        Storage::put('imports/users.csv', implode("\n", [
            'email,name,password,role',
            'ann@example.com,Doe, Ann,Shifted-Secret,User',
            'Doe, Bob,bob@example.com,Shifted-Secret,User',
        ]));

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        $job->refresh();
        $this->assertSame([['email' => 'ann@example.com'], []], array_column($job->errors, 'data'));
        $this->assertStringNotContainsString('Shifted-Secret', (string) json_encode($job->getAttributes()));
        $this->assertStringNotContainsString('Shifted-Secret', (string) Storage::get($job->error_file_path));
    }

    #[Test]
    public function a_shifted_password_is_not_kept_when_the_last_cell_is_empty(): void
    {
        $job = $this->import([], run: false);
        Storage::put('imports/users.csv', implode("\n", [
            'email,name,password,role,note',
            'ann@example.com,Doe, Ann,Shifted-Secret,,',
            'not-an-email,Doe,x,,Shifted-Secret',
        ]));

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        $job->refresh();
        $this->assertSame([['email' => 'ann@example.com', 'name' => 'Doe'], []], array_column($job->errors, 'data'));
        $this->assertStringNotContainsString('Shifted-Secret', (string) json_encode($job->getAttributes()));
    }

    #[Test]
    public function a_password_that_slipped_under_email_is_not_kept(): void
    {
        $job = $this->import([], run: false);
        Storage::put('imports/users.csv', implode("\n", [
            'name,password,email,role',
            'Doe, Ann,Shifted-Secret,ann@example.com',
            'Doe, Jane,Shifted-Secret',
        ]));

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        $job->refresh();
        $this->assertSame([[], []], array_column($job->errors, 'data'));
        $this->assertStringNotContainsString('Shifted-Secret', (string) json_encode($job->getAttributes()));
        $this->assertStringNotContainsString('Shifted-Secret', (string) Storage::get($job->error_file_path));
    }

    #[Test]
    public function a_role_of_the_api_guard_alone_does_not_exist_for_the_import(): void
    {
        $this->organization->roles()->create(['name' => 'Api Only', 'guard_name' => 'api']);
        $job = $this->import([], run: false);
        Storage::put('imports/users.csv', "email,name,role\nann@example.com,Ann,Api Only\n");

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        $this->assertSame([['The role does not exist']], array_column($job->fresh()->errors, 'errors'));
    }

    #[Test]
    public function a_row_that_is_not_utf8_is_refused_and_does_not_stop_the_others(): void
    {
        User::factory()->create(['email' => 'taken@example.com']);
        $job = $this->import([], run: false);
        Storage::put('imports/users.csv', implode("\n", [
            'email,name',
            'first@example.com,First',
            'taken@example.com,Taken',
            "latin@example.com,M\xFCller",
            "wrong,M\xFCller",
            'utf8@example.com,Müller',
        ]));

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        $job->refresh();
        $reason = 'The row is not UTF-8 text. Save the file as CSV UTF-8 and upload it again.';
        $this->assertSame([2, 3, 5], [$job->successful_records, $job->failed_records, $job->processed_records]);
        $this->assertEqualsCanonicalizing(
            [[4, $reason], [5, $reason], [3, 'A user with this email already exists.']],
            array_map(fn (array $error): array => [$error['row'], $error['errors'][0]], $job->errors),
        );
        $this->assertDatabaseHas('users', ['email' => 'utf8@example.com', 'name' => 'Müller']);
        $this->assertDatabaseMissing('users', ['email' => 'latin@example.com']);
    }

    #[Test]
    #[TestWith(["email,name,stra\xDFe\nfirst@example.com,First,x\n"])]
    #[TestWith(["email,name,note\nfirst@example.com,First,Stra\xDFe\n"])]
    public function another_encoding_in_a_column_that_is_ignored_does_not_matter(string $csv): void
    {
        $job = $this->import([], run: false);
        Storage::put('imports/users.csv', $csv);

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        $this->assertSame(BulkImportJob::STATUS_COMPLETED, $job->fresh()->status);
        $this->assertDatabaseHas('users', ['email' => 'first@example.com', 'name' => 'First']);
    }

    #[Test]
    public function a_required_column_whose_header_is_in_another_encoding_is_explained(): void
    {
        $job = $this->import([], run: false);
        Storage::put('imports/users.csv', "email,n\xE4me\nfirst@example.com,First\n");

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        $this->assertSame([['The row is not UTF-8 text. Save the file as CSV UTF-8 and upload it again.']], array_column($job->fresh()->errors, 'errors'));
    }

    #[Test]
    public function the_random_password_is_hashed_once_for_the_whole_import(): void
    {
        $this->import(['first@example.com', 'second@example.com', 'third@example.com']);

        $this->assertCount(1, User::where('organization_id', $this->organization->id)->pluck('password')->unique());
    }

    #[Test]
    public function it_completes_on_a_retry_after_a_failed_attempt(): void
    {
        $job = $this->import(['first@example.com', 'second@example.com'], run: false);
        $csv = Storage::get('imports/users.csv');
        Storage::delete('imports/users.csv');
        $this->assertThrows(fn () => (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class)));
        Storage::put('imports/users.csv', $csv);

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        $job->refresh();
        $this->assertSame(BulkImportJob::STATUS_COMPLETED, $job->status);
        $this->assertSame([2, 0, 2], [$job->successful_records, $job->failed_records, $job->processed_records]);
    }

    #[Test]
    public function it_records_when_an_import_with_errors_finished(): void
    {
        $job = $this->import(['not-an-email', 'first@example.com']);

        $this->assertNotNull($job->completed_at);
        $this->assertNotNull($job->processing_time);
    }

    #[Test]
    public function it_writes_rejected_text_as_text_in_the_report(): void
    {
        $job = $this->import([]);
        $job->update(['status' => BulkImportJob::STATUS_PENDING, 'records' => [['email' => 'x,=1+1', 'name' => 'Wrong']], 'errors' => null]);

        (new ProcessBulkImportJob($job))->handle();

        $rows = IOFactory::load(Storage::path($job->fresh()->error_file_path))->getActiveSheet()->toArray(calculateFormulas: false);
        $this->assertSame([['Row', 'Email', 'Error'], ['1', 'x,=1+1', 'Invalid email address']], $rows);
    }

    /**
     * @param  array<int, string>  $emails
     */
    private function import(array $emails, bool $run = true): BulkImportJob
    {
        Storage::put('imports/users.csv', "email,name,password\n".implode("\n", array_map(fn (string $email): string => "{$email},Imported User,Password123!", $emails)));
        $job = BulkImportJob::factory()->create([
            'organization_id' => $this->organization->id,
            'created_by' => $this->createSuperAdmin()->id,
            'type' => 'import',
            'file_format' => 'csv',
            'file_path' => 'imports/users.csv',
            'status' => BulkImportJob::STATUS_PENDING,
            'options' => ['skip_invalid' => true, 'organization_id' => $this->organization->id],
            'records' => null,
            'errors' => null,
            'total_records' => 0,
            'processed_records' => 0,
            'successful_records' => 0,
            'failed_records' => 0,
        ]);

        if ($run) {
            (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));
        }

        return $job->fresh();
    }
}
