<?php

namespace Tests\Integration\BulkOperations;

use App\Jobs\ExportUsersJob;
use App\Jobs\ProcessBulkImportJob;
use App\Models\BulkImportJob;
use App\Models\User;
use App\Services\BulkImport\BulkImportService;
use App\Services\BulkImport\Parsers\CsvParser;
use Exception;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Facades\Validator;
use Mockery;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class BulkJobCancellationTest extends IntegrationTestCase
{
    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        $this->owner = $this->createApiOrganizationOwner(['organization_id' => $this->createOrganization()->id]);
    }

    #[Test]
    public function an_import_cancelled_in_the_queue_creates_nobody(): void
    {
        $job = $this->bulkJob(BulkImportJob::TYPE_IMPORT);
        $queued = new ProcessBulkImportJob($job->fresh());
        app(BulkImportService::class)->cancel($job);

        $queued->handle();

        $this->assertSame(BulkImportJob::STATUS_CANCELLED, $job->fresh()->status);
        $this->assertDatabaseMissing('users', ['email' => 'user1@example.com']);
    }

    #[Test]
    public function an_import_cancelled_while_running_skips_the_remaining_batches(): void
    {
        $job = $this->bulkJob(BulkImportJob::TYPE_IMPORT);
        Event::listen('eloquent.created: '.User::class, fn () => app(BulkImportService::class)->cancel($job->fresh()));

        (new ProcessBulkImportJob($job->fresh()))->handle();

        $job->refresh();
        $this->assertSame(BulkImportJob::STATUS_CANCELLED, $job->status);
        $this->assertSame([2, 2], [$job->successful_records, $job->processed_records]);
        $this->assertDatabaseHas('users', ['email' => 'user2@example.com']);
        $this->assertDatabaseMissing('users', ['email' => 'user3@example.com']);
    }

    #[Test]
    public function an_uploaded_import_cancelled_while_running_skips_the_remaining_batches(): void
    {
        Validator::fakeDnsLookups();
        $job = $this->uploadedImport();
        Event::listen('eloquent.created: '.User::class, fn () => app(BulkImportService::class)->cancel($job->fresh()));

        (new ProcessBulkImportJob($job->fresh()))->handle(app(BulkImportService::class));

        $this->assertSame(BulkImportJob::STATUS_CANCELLED, $job->fresh()->status);
        $this->assertDatabaseHas('users', ['email' => 'user2@example.com']);
        $this->assertDatabaseMissing('users', ['email' => 'user3@example.com']);
    }

    #[Test]
    public function an_import_cancelled_and_deleted_while_running_skips_the_remaining_batches(): void
    {
        $job = $this->bulkJob(BulkImportJob::TYPE_IMPORT);
        Event::listen('eloquent.created: '.User::class, function () use ($job): void {
            app(BulkImportService::class)->cancel($job);
            $job->delete();
        });

        (new ProcessBulkImportJob($job->fresh()))->handle();

        $this->assertDatabaseMissing('users', ['email' => 'user3@example.com']);
    }

    #[Test]
    public function a_failure_after_the_cancellation_keeps_the_job_cancelled(): void
    {
        $job = $this->bulkJob(BulkImportJob::TYPE_IMPORT);
        $queued = new ProcessBulkImportJob($job->fresh());
        app(BulkImportService::class)->cancel($job);

        $queued->failed(new Exception('Storage error'));

        $this->assertSame(BulkImportJob::STATUS_CANCELLED, $job->fresh()->status);
    }

    #[Test]
    public function an_automatic_attempt_does_not_run_beside_a_manual_retry(): void
    {
        Queue::fake();
        Validator::fakeDnsLookups();
        $job = $this->uploadedImport();
        $csv = Storage::get($job->file_path);
        Storage::delete($job->file_path);
        $this->assertThrows(fn () => (new ProcessBulkImportJob($job->fresh()))->handle(app(BulkImportService::class)));

        $this->assertThrows(fn () => app(BulkImportService::class)->retry($job->fresh()), RuntimeException::class);
        Storage::put($job->file_path, $csv);
        (new ProcessBulkImportJob($job->fresh()))->handle(app(BulkImportService::class));
        (new ProcessBulkImportJob($job->fresh()))->handle(app(BulkImportService::class));

        $job->refresh();
        $this->assertSame(BulkImportJob::STATUS_COMPLETED, $job->status);
        $this->assertSame([4, 0], [$job->successful_records, $job->failed_records]);
    }

    #[Test]
    public function two_retries_of_one_job_start_it_once(): void
    {
        Queue::fake();
        $job = $this->bulkJob(BulkImportJob::TYPE_IMPORT);
        $job->markAsFailed('Import failed');
        [$first, $second] = [$job->fresh(), $job->fresh()];

        app(BulkImportService::class)->retry($first);
        $this->assertThrows(fn () => app(BulkImportService::class)->retry($second), RuntimeException::class);

        Queue::assertPushedTimes(ProcessBulkImportJob::class, 1);
    }

    #[Test]
    public function an_export_cancelled_while_its_file_is_written_leaves_no_file(): void
    {
        $job = $this->bulkJob(BulkImportJob::TYPE_EXPORT);
        $parser = Mockery::mock(CsvParser::class);
        $parser->shouldReceive('generate')->andReturnUsing(function () use ($job): string {
            app(BulkImportService::class)->cancel($job->fresh());
            Storage::put('exports/users.csv', 'email');

            return 'exports/users.csv';
        });
        $service = Mockery::mock(BulkImportService::class)->makePartial();
        $service->shouldReceive('getParser')->andReturn($parser);

        (new ExportUsersJob($job->fresh()))->handle($service);

        $job->refresh();
        $this->assertSame([BulkImportJob::STATUS_CANCELLED, null], [$job->status, $job->file_path]);
        $this->assertSame([], Storage::disk('local')->allFiles());
    }

    #[Test]
    public function an_export_cancelled_in_the_queue_writes_no_file(): void
    {
        $job = $this->bulkJob(BulkImportJob::TYPE_EXPORT);
        $queued = new ExportUsersJob($job->fresh());
        app(BulkImportService::class)->cancel($job);

        $queued->handle(app(BulkImportService::class));

        $this->assertSame(BulkImportJob::STATUS_CANCELLED, $job->fresh()->status);
        $this->assertSame([], Storage::disk('local')->allFiles());
    }

    #[Test]
    public function an_export_cancelled_while_running_writes_no_file(): void
    {
        $job = $this->bulkJob(BulkImportJob::TYPE_EXPORT);
        Event::listen('eloquent.retrieved: '.User::class, fn () => app(BulkImportService::class)->cancel($job->fresh()));

        (new ExportUsersJob($job->fresh()))->handle(app(BulkImportService::class));

        $this->assertSame(BulkImportJob::STATUS_CANCELLED, $job->fresh()->status);
        $this->assertSame([], Storage::disk('local')->allFiles());
    }

    private function uploadedImport(): BulkImportJob
    {
        $job = $this->bulkJob(BulkImportJob::TYPE_IMPORT);
        Storage::put('imports/users.csv', "email,name,password\n".implode("\n", array_map(fn (int $number): string => "user{$number}@example.com,New User,Password123!", range(1, 4))));
        $job->update(['records' => null, 'file_path' => 'imports/users.csv']);

        return $job;
    }

    private function bulkJob(string $type): BulkImportJob
    {
        return BulkImportJob::factory()->create([
            'type' => $type,
            'organization_id' => $this->owner->organization_id,
            'created_by' => $this->owner->id,
            'status' => BulkImportJob::STATUS_PENDING,
            'file_format' => 'csv',
            'options' => ['format' => 'csv', 'batch_size' => 2, 'organization_id' => $this->owner->organization_id],
            'records' => $type === BulkImportJob::TYPE_IMPORT
                ? array_map(fn (int $number): array => ['name' => 'New User', 'email' => "user{$number}@example.com"], range(1, 4))
                : null,
            'file_path' => null,
            'errors' => null,
            'processed_records' => 0,
            'successful_records' => 0,
            'failed_records' => 0,
        ]);
    }
}
