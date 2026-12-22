<?php

namespace Tests\Integration\BulkOperations;

use App\Jobs\ExportUsersJob;
use App\Jobs\ProcessBulkImportJob;
use App\Models\BulkImportJob;
use App\Models\User;
use App\Services\BulkImport\BulkImportService;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Storage;
use PHPUnit\Framework\Attributes\Test;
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
