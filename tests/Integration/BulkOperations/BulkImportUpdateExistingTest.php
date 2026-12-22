<?php

namespace Tests\Integration\BulkOperations;

use App\Jobs\ProcessBulkImportJob;
use App\Models\BulkImportJob;
use App\Models\Organization;
use App\Models\User;
use App\Services\BulkImport\BulkImportService;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Facades\Validator;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class BulkImportUpdateExistingTest extends IntegrationTestCase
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
    public function it_updates_the_name_and_leaves_password_and_roles_alone(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
        $existing = $this->existingUser();
        $password = $existing->password;

        $job = $this->import($owner, ['existing@example.com', 'new@example.com'], ['default_role' => 'User Manager']);

        $this->assertSame(BulkImportJob::STATUS_COMPLETED, $job->status);
        $this->assertSame([2, 0, 2], [$job->successful_records, $job->failed_records, $job->processed_records]);
        $existing->refresh();
        $this->assertSame('Changed Name', $existing->name);
        $this->assertSame($password, $existing->password);
        $this->assertDatabaseMissing('model_has_roles', ['model_id' => $existing->id]);
        $this->assertDatabaseHas('model_has_roles', ['model_id' => User::where('email', 'new@example.com')->sole()->id]);
        $this->assertSame(1, User::where('email', 'existing@example.com')->count());
    }

    #[Test]
    public function it_rejects_an_existing_user_without_the_option(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
        $existing = $this->existingUser();

        $job = $this->import($owner, ['existing@example.com'], ['update_existing' => false]);

        $this->assertRejected($job, $existing, 'Email already exists in the system');
    }

    #[Test]
    public function it_does_not_touch_a_user_of_another_organization(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
        $foreign = $this->existingUser($this->createOrganization());

        $job = $this->import($owner, ['existing@example.com']);

        $this->assertRejected($job, $foreign, 'A user with this email already exists.');
    }

    #[Test]
    public function it_does_not_update_when_the_creator_may_not_update_users(): void
    {
        $creator = $this->createApiUser(['organization_id' => $this->organization->id]);
        $creator->givePermissionTo('users.create');
        $existing = $this->existingUser();

        $job = $this->import($creator, ['existing@example.com']);

        $this->assertRejected($job, $existing, 'You cannot update this user.');
    }

    #[Test]
    public function it_does_not_update_a_user_with_more_permissions_than_the_creator(): void
    {
        $creator = $this->createApiUser(['organization_id' => $this->organization->id]);
        $creator->givePermissionTo('users.create', 'users.update');
        $target = $this->createApiOrganizationOwner([
            'organization_id' => $this->organization->id,
            'email' => 'existing@example.com',
            'name' => 'Original Name',
        ]);

        $job = $this->import($creator, ['existing@example.com']);

        $this->assertRejected($job, $target, 'You cannot update this user.');
    }

    #[Test]
    public function it_does_not_update_a_deleted_user(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
        $deleted = $this->existingUser();
        $deleted->delete();

        $job = $this->import($owner, ['existing@example.com']);

        $this->assertRejected($job, $deleted, 'This email belongs to a deleted user.');
    }

    private function assertRejected(BulkImportJob $job, User $user, string $reason): void
    {
        $this->assertSame([0, 1], [$job->successful_records, $job->failed_records]);
        $this->assertSame([$reason], $job->errors[0]['errors']);
        $this->assertDatabaseHas('users', ['id' => $user->id, 'name' => 'Original Name']);
    }

    private function existingUser(?Organization $organization = null): User
    {
        return User::factory()->create([
            'organization_id' => ($organization ?? $this->organization)->id,
            'email' => 'existing@example.com',
            'name' => 'Original Name',
        ]);
    }

    /**
     * @param  list<string>  $emails
     * @param  array<string, mixed>  $options
     */
    private function import(User $creator, array $emails, array $options = []): BulkImportJob
    {
        Storage::put('imports/users.csv', "email,name,password\n".implode("\n", array_map(fn (string $email): string => "{$email},Changed Name,NewPassword123!", $emails)));
        $job = BulkImportJob::factory()->create([
            'organization_id' => $this->organization->id,
            'created_by' => $creator->id,
            'type' => BulkImportJob::TYPE_IMPORT,
            'file_format' => 'csv',
            'file_path' => 'imports/users.csv',
            'status' => BulkImportJob::STATUS_PENDING,
            'options' => $options + ['update_existing' => true, 'organization_id' => $this->organization->id],
            'records' => null,
            'errors' => null,
        ]);

        (new ProcessBulkImportJob($job))->handle(app(BulkImportService::class));

        return $job->refresh();
    }
}
