<?php

namespace Tests\Integration\BulkOperations;

use App\Models\BulkImportJob;
use App\Models\Organization;
use App\Models\User;
use Closure;
use Egulias\EmailValidator\EmailValidator;
use Egulias\EmailValidator\Validation\DNSCheckValidation;
use Egulias\EmailValidator\Validation\EmailValidation;
use Egulias\EmailValidator\Validation\MultipleValidationWithAnd;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Facades\Validator;
use PhpOffice\PhpSpreadsheet\Cell\Coordinate;
use PhpOffice\PhpSpreadsheet\RichText\RichText;
use PhpOffice\PhpSpreadsheet\Spreadsheet;
use PhpOffice\PhpSpreadsheet\Writer\Xlsx;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class BulkImportLargeFileTest extends IntegrationTestCase
{
    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        Validator::fakeDnsLookups();
        $this->organization = $this->createOrganization();
    }

    #[Test]
    public function it_looks_up_a_domain_once_for_the_whole_file(): void
    {
        $lookups = $this->recordDnsLookups();

        $job = $this->import($this->csv(['a@first.org', 'b@first.org', 'c@FIRST.org', 'd@second.org']));

        $this->assertSame(4, $job->successful_records);
        $this->assertSame(['first.org', 'second.org'], $lookups());
    }

    #[Test]
    public function a_lookup_that_fails_once_does_not_refuse_the_domain(): void
    {
        $lookups = $this->recordDnsLookups(failures: 1);

        $job = $this->import($this->csv(['a@first.org', 'b@first.org']));

        $this->assertSame([2, 0], [$job->successful_records, $job->failed_records]);
        $this->assertSame(['first.org', 'first.org'], $lookups());
    }

    #[Test]
    public function it_refuses_every_row_of_a_domain_without_mail(): void
    {
        $lookups = $this->recordDnsLookups(failures: 100);

        $job = $this->import($this->csv(['a@first.org', 'b@first.org', 'c@first.org']));

        $this->assertSame([['Invalid email format'], ['Invalid email format'], ['Invalid email format']], array_column($job->errors, 'errors'));
        $this->assertCount(2, $lookups());
    }

    #[Test]
    public function it_writes_the_refused_rows_of_a_batch_together(): void
    {
        foreach (range(1, 12) as $number) {
            User::factory()->create(['email' => "taken{$number}@example.org"]);
        }
        $emails = [...array_map(fn (int $n): string => "wrong{$n}", range(1, 12)), ...array_map(fn (int $n): string => "taken{$n}@example.org", range(1, 12))];
        $writes = 0;
        DB::listen(function ($query) use (&$writes): void {
            $writes += (int) preg_match('/^update "bulk_import_jobs" set .*"errors" = /', $query->sql);
        });

        $job = $this->import($this->csv($emails));

        $this->assertSame([0, 24, 24], [$job->successful_records, $job->failed_records, $job->processed_records]);
        $this->assertSame(range(2, 25), array_column($job->errors, 'row'));
        $this->assertLessThanOrEqual(3, $writes);
    }

    #[Test]
    public function it_reads_more_than_26_columns_of_an_excel_file(): void
    {
        $headers = ['email', ...array_map(fn (int $n): string => "note{$n}", range(1, 28)), 'name'];
        $row = ['wide@example.org', ...array_fill(0, 28, 'x'), 'Wide Row'];

        $job = $this->import($this->xlsx([$headers, $row]));

        $this->assertSame([], $job->errors ?? []);
        $this->assertDatabaseHas('users', ['email' => 'wide@example.org', 'name' => 'Wide Row']);
    }

    #[Test]
    public function it_reads_formatted_text_in_an_excel_cell(): void
    {
        $role = new RichText;
        $role->createText('Us');
        $role->createTextRun('er')->getFont()?->setBold(true);

        $job = $this->import($this->xlsx([['email', 'name', 'role'], ['bold@example.org', 'Bold', $role]]));

        $this->assertSame([], $job->errors ?? []);
        $this->assertCount(1, $this->assignedRolesNamed(User::where('email', 'bold@example.org')->sole(), 'User'));
    }

    private function import(UploadedFile $file): BulkImportJob
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);

        $this->actingAsApiUserWithToken($owner, ['users.manage'])
            ->post('/api/v1/bulk/users/import', ['file' => $file], ['Accept' => 'application/json'])
            ->assertCreated();

        return BulkImportJob::sole();
    }

    /**
     * @param  list<string>  $emails
     */
    private function csv(array $emails): UploadedFile
    {
        return UploadedFile::fake()->createWithContent('users.csv', "email,name\n".implode("\n", array_map(fn (string $email): string => "{$email},Imported", $emails)));
    }

    /**
     * @param  list<list<string|RichText>>  $rows
     */
    private function xlsx(array $rows): UploadedFile
    {
        $spreadsheet = new Spreadsheet;
        foreach ($rows as $rowIndex => $cells) {
            foreach ($cells as $columnIndex => $value) {
                $spreadsheet->getActiveSheet()->setCellValue(Coordinate::stringFromColumnIndex($columnIndex + 1).($rowIndex + 1), $value);
            }
        }
        $path = (string) tempnam(sys_get_temp_dir(), 'import');
        $this->beforeApplicationDestroyed(fn () => unlink($path));
        (new Xlsx($spreadsheet))->save($path);

        return new UploadedFile($path, 'users.xlsx', test: true);
    }

    private function recordDnsLookups(int $failures = 0): Closure
    {
        $validator = new class($failures) extends EmailValidator
        {
            /** @var list<string> */
            public array $hosts = [];

            public function __construct(private int $failures)
            {
                parent::__construct();
            }

            public function isValid(string $email, EmailValidation $emailValidation): bool
            {
                $checks = $emailValidation instanceof MultipleValidationWithAnd
                    ? (fn (): array => $this->validations)->call($emailValidation)
                    : [$emailValidation];

                foreach ($checks as $check) {
                    if ($check instanceof DNSCheckValidation) {
                        $this->hosts[] = substr((string) strrchr($email, '@'), 1);

                        return --$this->failures < 0;
                    }
                }

                return parent::isValid($email, $emailValidation);
            }
        };
        $this->app->instance(EmailValidator::class, $validator);

        return fn (): array => $validator->hosts;
    }
}
