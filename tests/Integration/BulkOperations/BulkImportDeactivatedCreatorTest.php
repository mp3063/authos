<?php

namespace Tests\Integration\BulkOperations;

use App\Jobs\ProcessBulkImportJob;
use App\Models\BulkImportJob;
use App\Models\User;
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
