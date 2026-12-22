<?php

namespace Tests\Integration\BulkOperations;

use App\Models\BulkImportJob;
use Illuminate\Console\Scheduling\Event;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Storage;
use Mockery;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class PurgeBulkJobFilesTest extends IntegrationTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
    }

    #[Test]
    public function it_deletes_the_files_of_old_finished_jobs_and_keeps_the_rows(): void
    {
        $failed = $this->bulkJob(BulkImportJob::TYPE_IMPORT, BulkImportJob::STATUS_FAILED, 31);
        $export = $this->bulkJob(BulkImportJob::TYPE_EXPORT, BulkImportJob::STATUS_COMPLETED, 31);

        $this->artisan('bulk-jobs:purge-files')->assertSuccessful();

        foreach ([$failed, $export] as $job) {
            $this->assertDatabaseHas('bulk_import_jobs', ['id' => $job->id, 'file_path' => null, 'error_file_path' => null]);
        }
        $this->assertSame([], Storage::disk('local')->allFiles());
    }

    #[Test]
    public function it_leaves_recent_and_unfinished_jobs_alone(): void
    {
        $this->bulkJob(BulkImportJob::TYPE_IMPORT, BulkImportJob::STATUS_FAILED, 29);
        $this->bulkJob(BulkImportJob::TYPE_EXPORT, BulkImportJob::STATUS_COMPLETED, 29);
        $this->bulkJob(BulkImportJob::TYPE_IMPORT, BulkImportJob::STATUS_PENDING, 90);
        $this->bulkJob(BulkImportJob::TYPE_IMPORT, BulkImportJob::STATUS_PROCESSING, 90);

        $this->artisan('bulk-jobs:purge-files')->assertSuccessful();

        $this->assertCount(8, Storage::disk('local')->allFiles());
    }

    #[Test]
    public function it_deletes_the_upload_of_a_recently_completed_import_but_not_its_error_report(): void
    {
        $job = $this->bulkJob(BulkImportJob::TYPE_IMPORT, BulkImportJob::STATUS_COMPLETED_WITH_ERRORS, 1);

        $this->artisan('bulk-jobs:purge-files')->assertSuccessful();

        $this->assertSame([$job->error_file_path], Storage::disk('local')->allFiles());
        $this->assertNull($job->fresh()->file_path);
    }

    #[Test]
    public function it_leaves_a_job_alone_that_was_retried_after_it_was_listed(): void
    {
        $first = $this->bulkJob(BulkImportJob::TYPE_IMPORT, BulkImportJob::STATUS_FAILED, 31);
        $second = $this->bulkJob(BulkImportJob::TYPE_IMPORT, BulkImportJob::STATUS_FAILED, 31);
        BulkImportJob::updated(function (BulkImportJob $job) use ($first, $second): void {
            if ($job->is($first)) {
                BulkImportJob::whereKey($second->id)->toBase()->update(['status' => BulkImportJob::STATUS_PENDING]);
            }
        });

        $this->artisan('bulk-jobs:purge-files')->assertSuccessful();

        Storage::disk('local')->assertMissing($first->file_path);
        Storage::disk('local')->assertExists($second->file_path);
    }

    #[Test]
    public function it_deletes_direct_user_exports_after_a_day_and_no_other_export(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->createOrganization()->id]);
        $this->actingAs($owner, 'api')
            ->postJson("/api/v1/organizations/{$owner->organization_id}/bulk/export-users", ['format' => 'csv'])
            ->assertOk();
        [$export] = Storage::disk('local')->files('exports');
        Storage::disk('local')->put('exports/audit-export-1-2026-10-07-135641.json', '[]');
        Storage::disk('local')->put('exports/users_export_5.csv', 'email');

        $this->artisan('bulk-jobs:purge-files')->assertSuccessful();
        Storage::disk('local')->assertExists($export);

        $this->travel(25)->hours();
        $this->artisan('bulk-jobs:purge-files')->assertSuccessful();
        Storage::disk('local')->assertMissing($export);
        $this->assertCount(2, Storage::disk('local')->allFiles());
    }

    #[Test]
    public function it_removes_the_row_data_from_the_errors_of_old_jobs_only(): void
    {
        $old = $this->travelTo(now()->subDays(31), fn (): BulkImportJob => $this->jobWithRejectedRow());
        $recent = $this->jobWithRejectedRow();

        $this->artisan('bulk-jobs:purge-files')->assertSuccessful();

        $this->assertStringNotContainsString('ann@example.com', (string) json_encode($old->fresh()->errors));
        $this->assertSame([3, ['Invalid email format']], [$old->fresh()->errors[0]['row'], $old->fresh()->errors[0]['errors']]);
        $this->assertSame('ann@example.com', $recent->fresh()->errors[0]['data']['email']);
    }

    #[Test]
    public function a_failed_delete_is_tried_again_by_the_next_run(): void
    {
        $job = $this->travelTo(now()->subDays(31), function (): BulkImportJob {
            $job = $this->jobWithRejectedRow();
            Storage::disk('local')->put('exports/errors_x.csv', 'row');
            $job->update(['error_file_path' => 'exports/errors_x.csv']);

            return $job;
        });
        $real = Storage::disk('local');
        $broken = Mockery::mock($real)->makePartial();
        $broken->shouldReceive('delete')->andReturnFalse();
        Storage::set('local', $broken);
        $this->artisan('bulk-jobs:purge-files')->assertSuccessful();
        $this->assertSame('exports/errors_x.csv', $job->fresh()->error_file_path);
        Storage::set('local', $real);

        $this->artisan('bulk-jobs:purge-files')->assertSuccessful();

        $this->assertNull($job->fresh()->error_file_path);
        $real->assertMissing('exports/errors_x.csv');
    }

    #[Test]
    public function a_dry_run_reports_rejected_rows_and_keeps_them(): void
    {
        $job = $this->travelTo(now()->subDays(31), fn (): BulkImportJob => $this->jobWithRejectedRow());

        $this->artisan('bulk-jobs:purge-files', ['--dry-run' => true])
            ->expectsOutputToContain('Would delete 0 files and the rejected rows of 1 jobs')
            ->assertSuccessful();

        $this->assertSame('ann@example.com', $job->fresh()->errors[0]['data']['email']);
    }

    #[Test]
    public function a_dry_run_deletes_deletes_nothing(): void
    {
        $this->bulkJob(BulkImportJob::TYPE_IMPORT, BulkImportJob::STATUS_FAILED, 31);

        $this->artisan('bulk-jobs:purge-files', ['--dry-run' => true])
            ->expectsOutputToContain('Would delete 2 files')
            ->assertSuccessful();

        $this->assertCount(2, Storage::disk('local')->allFiles());
    }

    #[Test]
    public function it_refuses_a_period_below_one_day(): void
    {
        $this->bulkJob(BulkImportJob::TYPE_IMPORT, BulkImportJob::STATUS_FAILED, 31);

        $this->artisan('bulk-jobs:purge-files', ['--days' => '0'])->assertFailed();

        $this->assertCount(2, Storage::disk('local')->allFiles());
    }

    #[Test]
    public function it_runs_every_day(): void
    {
        $event = collect(app(Schedule::class)->events())->sole(fn (Event $event): bool => str_contains((string) $event->command, 'bulk-jobs:purge-files'));

        $this->assertSame('0 4 * * *', $event->expression);
    }

    private function jobWithRejectedRow(): BulkImportJob
    {
        $job = BulkImportJob::factory()->create(['status' => BulkImportJob::STATUS_COMPLETED_WITH_ERRORS, 'file_path' => null, 'errors' => null]);
        $job->addValidationError(3, ['email' => 'ann@example.com', 'name' => 'Ann'], ['Invalid email format']);

        return $job;
    }

    private function bulkJob(string $type, string $status, int $daysOld): BulkImportJob
    {
        return $this->travelTo(now()->subDays($daysOld), function () use ($type, $status): BulkImportJob {
            $name = fake()->unique()->uuid();
            Storage::disk('local')->put("files/{$name}.csv", 'email');
            Storage::disk('local')->put("errors/{$name}.csv", 'row');

            return BulkImportJob::factory()->create([
                'type' => $type,
                'status' => $status,
                'file_path' => "files/{$name}.csv",
                'error_file_path' => "errors/{$name}.csv",
            ]);
        });
    }
}
