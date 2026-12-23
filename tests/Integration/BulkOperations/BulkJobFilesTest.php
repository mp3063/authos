<?php

namespace Tests\Integration\BulkOperations;

use App\Jobs\ExportUsersJob;
use App\Jobs\ProcessBulkImportJob;
use App\Models\BulkImportJob;
use App\Models\User;
use App\Services\BulkImport\BulkImportService;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Facades\Validator;
use Mockery;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class BulkJobFilesTest extends IntegrationTestCase
{
    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        Validator::fakeDnsLookups();
        $this->owner = $this->createApiOrganizationOwner(['organization_id' => $this->createOrganization()->id]);
    }

    #[Test]
    #[TestWith(['new@example.com', BulkImportJob::STATUS_COMPLETED])]
    #[TestWith(['not-an-email', BulkImportJob::STATUS_COMPLETED_WITH_ERRORS])]
    public function a_finished_import_deletes_its_upload(string $email, string $status): void
    {
        $job = $this->import($email);

        $this->runImport($job);

        $job->refresh();
        $this->assertSame([$status, null], [$job->status, $job->file_path]);
        Storage::disk('local')->assertMissing('imports/users.csv');
        $this->assertSame($status === BulkImportJob::STATUS_COMPLETED_WITH_ERRORS, $job->error_file_path !== null && Storage::exists($job->error_file_path));
    }

    #[Test]
    public function a_cancelled_import_deletes_its_upload(): void
    {
        $job = $this->import();

        app(BulkImportService::class)->cancel($job);

        $this->assertNull($job->fresh()->file_path);
        Storage::disk('local')->assertMissing('imports/users.csv');
    }

    #[Test]
    public function a_failed_import_keeps_its_upload_for_a_retry(): void
    {
        $job = $this->import();

        $job->markAsFailed('Import failed');

        $this->assertSame('imports/users.csv', $job->fresh()->file_path);
        Storage::disk('local')->assertExists('imports/users.csv');
    }

    #[Test]
    public function a_completed_export_keeps_its_file(): void
    {
        $job = $this->import();
        $job->update(['type' => BulkImportJob::TYPE_EXPORT, 'file_path' => null]);

        (new ExportUsersJob($job->fresh()))->handle(app(BulkImportService::class));

        Storage::assertExists($job->fresh()->file_path);
    }

    #[Test]
    public function an_import_finds_and_deletes_its_upload_when_the_default_disk_is_another(): void
    {
        config(['filesystems.disks.elsewhere' => ['driver' => 'local', 'root' => storage_path('framework/testing/elsewhere')], 'filesystems.default' => 'elsewhere']);
        Storage::fake('elsewhere');
        $job = $this->import();

        $this->runImport($job);

        $this->assertSame(BulkImportJob::STATUS_COMPLETED, $job->fresh()->status);
        Storage::disk('local')->assertMissing('imports/users.csv');
    }

    #[Test]
    #[TestWith(['csv'])]
    #[TestWith(['json'])]
    #[TestWith(['xlsx'])]
    public function an_export_is_private_and_downloadable_when_the_default_disk_is_public(string $format): void
    {
        config(['filesystems.default' => 'public']);
        Storage::fake('public');
        $job = $this->import();
        $job->update(['type' => BulkImportJob::TYPE_EXPORT, 'file_path' => null, 'file_format' => $format]);

        (new ExportUsersJob($job->fresh()))->handle(app(BulkImportService::class));

        $path = $job->fresh()->file_path;
        Storage::disk('local')->assertExists($path);
        $this->assertSame([], Storage::disk('public')->allFiles());
        $this->actingAsApiUserWithToken($this->owner, ['users.manage'])->get("/api/v1/bulk/exports/{$job->id}/download")->assertOk()->assertDownload();

        $job->fresh()->delete();
        Storage::disk('local')->assertMissing($path);
    }

    #[Test]
    public function an_error_report_is_private_and_downloadable_when_the_default_disk_is_public(): void
    {
        config(['filesystems.default' => 'public']);
        Storage::fake('public');
        $job = $this->import('not-an-email');

        $this->runImport($job);

        $path = $job->fresh()->error_file_path;
        Storage::disk('local')->assertExists($path);
        $this->assertSame([], Storage::disk('public')->allFiles());
        $this->actingAsApiUserWithToken($this->owner, ['users.manage'])->get("/api/v1/bulk/imports/{$job->id}/errors")->assertOk()->assertDownload();

        $job->fresh()->delete();
        Storage::disk('local')->assertMissing($path);
    }

    #[Test]
    public function the_job_answers_name_no_file(): void
    {
        $job = $this->import();
        $job->update(['error_file_path' => 'errors/users.csv']);

        $answer = $this->actingAsApiUserWithToken($this->owner, ['users.manage'])->getJson("/api/v1/bulk/imports/{$job->id}")->assertOk();

        $answer->assertJsonPath('data.id', $job->id)->assertJsonMissingPath('data.file_url')->assertJsonMissingPath('data.error_file_url');
        $this->assertStringNotContainsString('users.csv', (string) $answer->getContent());
        $list = $this->getJson('/api/v1/bulk/imports')->assertOk()->assertJsonPath('data.0.id', $job->id);
        $this->assertStringNotContainsString('users.csv', (string) $list->getContent());
    }

    #[Test]
    public function a_retry_without_the_upload_is_refused(): void
    {
        Queue::fake();
        $job = $this->import();
        $job->markAsFailed('Import failed');
        Storage::disk('local')->delete('imports/users.csv');

        $this->actingAsApiUserWithToken($this->owner, ['users.manage'])
            ->postJson("/api/v1/bulk/imports/{$job->id}/retry")
            ->assertConflict()
            ->assertJsonPath('message', 'The uploaded file is no longer available. Upload it again.');

        Queue::assertNotPushed(ProcessBulkImportJob::class);
        $this->assertSame(BulkImportJob::STATUS_FAILED, $job->fresh()->status);
    }

    #[Test]
    public function a_retry_removes_the_previous_error_report(): void
    {
        Queue::fake();
        $job = $this->import();
        $job->markAsFailed('Import failed');
        Storage::put('errors/old.csv', 'old');
        $job->update(['error_file_path' => 'errors/old.csv']);

        app(BulkImportService::class)->retry($job);

        $this->assertNull($job->fresh()->error_file_path);
        Storage::assertMissing('errors/old.csv');
        Storage::disk('local')->assertExists('imports/users.csv');
    }

    #[Test]
    public function a_file_that_could_not_be_deleted_stays_known(): void
    {
        $job = $this->import();
        $disk = Mockery::mock(Storage::disk('local'))->makePartial();
        $disk->shouldReceive('delete')->andReturnFalse();
        Storage::set('local', $disk);
        Log::spy();

        app(BulkImportService::class)->cancel($job);

        $this->assertSame([BulkImportJob::STATUS_CANCELLED, 'imports/users.csv'], [$job->fresh()->status, $job->fresh()->file_path]);
        Log::shouldHaveReceived('warning')->once();
    }

    #[Test]
    public function a_report_requested_during_the_import_leaves_no_second_file(): void
    {
        $job = $this->import('not-an-email');
        $job->addValidationErrors([['row' => 1, 'data' => ['email' => 'not-an-email'], 'errors' => ['Invalid email format']]]);
        $running = $job->fresh();
        app(BulkImportService::class)->generateErrorReport($job);
        $this->travel(5)->seconds();

        app(BulkImportService::class)->generateErrorReport($running);

        $this->assertSame(['exports/errors_'.$job->id.'.csv', 'imports/users.csv'], Storage::disk('local')->allFiles());
    }

    #[Test]
    public function a_second_attempt_of_an_export_replaces_its_file(): void
    {
        $job = $this->import();
        $job->update(['type' => BulkImportJob::TYPE_EXPORT, 'file_path' => null]);
        Storage::disk('local')->delete('imports/users.csv');

        foreach (range(1, 2) as $ignored) {
            $job->refresh()->update(['status' => BulkImportJob::STATUS_PROCESSING]);
            (new ExportUsersJob($job->fresh()))->handle(app(BulkImportService::class));
            $this->travel(5)->seconds();
        }

        $this->assertSame([$job->fresh()->file_path], Storage::disk('local')->allFiles());
    }

    #[Test]
    public function a_clean_second_attempt_drops_the_report_of_the_first(): void
    {
        $job = $this->import();
        Storage::put('exports/errors_old.csv', 'old');
        $job->update(['status' => BulkImportJob::STATUS_PROCESSING, 'error_file_path' => 'exports/errors_old.csv']);

        $this->runImport($job);

        $this->assertSame([BulkImportJob::STATUS_COMPLETED, null], [$job->fresh()->status, $job->fresh()->error_file_path]);
        Storage::assertMissing('exports/errors_old.csv');
    }

    private function runImport(BulkImportJob $job): void
    {
        (new ProcessBulkImportJob($job->fresh()))->handle(app(BulkImportService::class));
    }

    private function import(string $email = 'new@example.com'): BulkImportJob
    {
        Storage::disk('local')->put('imports/users.csv', "email,name,password\n{$email},New User,Password123!");

        return BulkImportJob::factory()->create([
            'type' => BulkImportJob::TYPE_IMPORT,
            'organization_id' => $this->owner->organization_id,
            'created_by' => $this->owner->id,
            'status' => BulkImportJob::STATUS_PENDING,
            'file_format' => 'csv',
            'file_path' => 'imports/users.csv',
            'options' => ['format' => 'csv', 'organization_id' => $this->owner->organization_id],
            'records' => null,
            'errors' => null,
        ]);
    }
}
