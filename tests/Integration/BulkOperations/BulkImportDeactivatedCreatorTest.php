<?php

namespace Tests\Integration\BulkOperations;

use App\Jobs\ExportUsersJob;
use App\Jobs\ProcessBulkImportJob;
use App\Models\BulkImportJob;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Queue;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class BulkImportDeactivatedCreatorTest extends IntegrationTestCase
{
    /**
     * @return array<string, array{callable(User): mixed}>
     */
    public static function deactivations(): array
    {
        return [
            'inactive user' => [fn (User $user) => $user->update(['is_active' => false])],
            'deleted user' => [fn (User $user) => $user->delete()],
            'lost permission' => [fn (User $user) => DB::table('model_has_roles')->where('model_id', $user->id)->delete()],
            'moved to another organization' => [fn (User $user) => $user->update(['organization_id' => Organization::factory()->create()->id])],
            'inactive organization' => [fn (User $user) => $user->organization->update(['is_active' => false])],
        ];
    }

    #[Test]
    #[DataProvider('deactivations')]
    public function it_does_not_import_for_a_creator_who_lost_access(callable $deactivate): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->createOrganization()->id]);
        $job = $this->importJob($owner);
        $deactivate($owner);

        (new ProcessBulkImportJob($job->fresh()))->handle();

        $this->assertSame(BulkImportJob::STATUS_FAILED, $job->fresh()->status);
        $this->assertDatabaseMissing('users', ['email' => 'new@example.com']);
    }

    #[Test]
    #[DataProvider('deactivations')]
    public function it_refuses_to_retry_such_an_import(callable $deactivate): void
    {
        Queue::fake();
        $organization = $this->createOrganization();
        $creator = $this->createApiOrganizationOwner(['organization_id' => $organization->id]);
        $job = $this->importJob($creator);
        $job->update(['status' => BulkImportJob::STATUS_FAILED]);
        $deactivate($creator);
        $admin = $this->createApiSuperAdmin();

        $this->actingAsApiUserWithToken($admin, ['users.manage'])
            ->postJson("/api/v1/bulk/imports/{$job->id}/retry")
            ->assertConflict()
            ->assertJsonPath('success', false);

        Queue::assertNotPushed(ProcessBulkImportJob::class);
        $this->assertSame(BulkImportJob::STATUS_FAILED, $job->fresh()->status);
    }

    #[Test]
    public function it_retries_an_export_whatever_its_creator_may_do(): void
    {
        Queue::fake();
        $creator = $this->createApiUser(['organization_id' => $this->createOrganization()->id]);
        $job = $this->importJob($creator);
        $job->update(['type' => BulkImportJob::TYPE_EXPORT, 'status' => BulkImportJob::STATUS_FAILED, 'successful_records' => 5]);

        $this->actingAsApiUserWithToken($this->createApiSuperAdmin(), ['users.manage'])
            ->postJson("/api/v1/bulk/imports/{$job->id}/retry")
            ->assertOk();

        Queue::assertPushed(ExportUsersJob::class);
        $this->assertSame(0, $job->fresh()->successful_records);
    }

    #[Test]
    public function it_imports_for_a_super_admin_without_an_organization(): void
    {
        $job = $this->importJob($this->createApiSuperAdmin(['organization_id' => null]));

        (new ProcessBulkImportJob($job->fresh()))->handle();

        $this->assertSame(BulkImportJob::STATUS_COMPLETED, $job->fresh()->status);
        $this->assertDatabaseHas('users', ['email' => 'new@example.com']);
    }

    private function importJob(User $creator): BulkImportJob
    {
        return BulkImportJob::factory()->create([
            'type' => BulkImportJob::TYPE_IMPORT,
            'organization_id' => $creator->organization_id,
            'created_by' => $creator->id,
            'status' => BulkImportJob::STATUS_PENDING,
            'options' => ['format' => 'csv'],
            'records' => [['name' => 'New User', 'email' => 'new@example.com']],
            'errors' => null,
        ]);
    }
}
