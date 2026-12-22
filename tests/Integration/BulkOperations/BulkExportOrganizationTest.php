<?php

namespace Tests\Integration\BulkOperations;

use App\Jobs\ExportUsersJob;
use App\Models\BulkImportJob;
use App\Models\Organization;
use App\Models\User;
use App\Services\BulkImport\BulkImportService;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Storage;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class BulkExportOrganizationTest extends IntegrationTestCase
{
    private Organization $own;

    private Organization $other;

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        Queue::fake();
        $this->own = $this->createOrganization();
        $this->other = $this->createOrganization();
        User::factory()->create(['organization_id' => $this->own->id, 'email' => 'own@example.com']);
        User::factory()->create(['organization_id' => $this->other->id, 'email' => 'other@example.com']);
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin(['organization_id' => $this->own->id]), ['users.manage']);
    }

    #[Test]
    public function a_super_admin_exports_their_own_organization_by_default(): void
    {
        $csv = $this->exportedCsv([]);

        $this->assertStringContainsString('own@example.com', $csv);
        $this->assertStringNotContainsString('other@example.com', $csv);
    }

    #[Test]
    public function a_super_admin_can_name_another_organization(): void
    {
        $csv = $this->exportedCsv(['organization_id' => $this->other->id]);

        $this->assertStringContainsString('other@example.com', $csv);
        $this->assertStringNotContainsString('own@example.com', $csv);
        $this->assertSame($this->other->id, BulkImportJob::sole()->organization_id);
    }

    #[Test]
    public function an_older_job_without_an_organization_in_its_options_stays_inside_its_own(): void
    {
        $job = BulkImportJob::factory()->create([
            'type' => BulkImportJob::TYPE_EXPORT,
            'status' => BulkImportJob::STATUS_PENDING,
            'organization_id' => $this->own->id,
            'file_format' => 'csv',
            'options' => ['format' => 'csv', 'organization_id' => null],
        ]);

        $csv = $this->runExport($job);

        $this->assertStringContainsString('own@example.com', $csv);
        $this->assertStringNotContainsString('other@example.com', $csv);
    }

    /**
     * @param  array<string, int>  $input
     */
    private function exportedCsv(array $input): string
    {
        $this->postJson('/api/v1/bulk/users/export', $input + ['format' => 'csv'])->assertCreated();

        return $this->runExport(BulkImportJob::sole());
    }

    private function runExport(BulkImportJob $job): string
    {
        (new ExportUsersJob($job))->handle(app(BulkImportService::class));

        return (string) Storage::get($job->fresh()->file_path);
    }
}
