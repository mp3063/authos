<?php

namespace Tests\Integration\BulkOperations;

use App\Models\BulkImportJob;
use App\Models\Organization;
use App\Models\Role;
use App\Models\User;
use App\Services\UserRoleService;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Facades\Validator;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class BulkImportRowRoleTest extends IntegrationTestCase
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
    public function it_assigns_the_role_of_the_row_and_the_default_role_to_a_row_without_one(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);

        $job = $this->import($owner, ['named@example.com,Named, User Manager ', 'blank@example.com,Blank,'], ['default_role' => 'User']);

        $this->assertSame(BulkImportJob::STATUS_COMPLETED, $job->status);
        $this->assertSame(['User Manager'], $this->roleNames('named@example.com'));
        $this->assertSame(['User'], $this->roleNames('blank@example.com'));
    }

    #[Test]
    public function it_assigns_no_role_when_neither_the_row_nor_the_request_names_one(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);

        $job = $this->import($owner, ['blank@example.com,Blank,']);

        $this->assertSame(BulkImportJob::STATUS_COMPLETED, $job->status);
        $this->assertSame([], $this->roleNames('blank@example.com'));
    }

    #[Test]
    public function it_refuses_a_row_with_a_role_the_creator_may_not_grant(): void
    {
        $admin = $this->createApiOrganizationAdmin(['organization_id' => $this->organization->id]);

        $job = $this->import($admin, ['boss@example.com,Boss,Organization Owner', 'fine@example.com,Fine,User']);

        $this->assertSame([[2, ["You cannot grant the role 'Organization Owner'"]]], $this->reasons($job));
        $this->assertSame([1, 1, 2], [$job->successful_records, $job->failed_records, $job->processed_records]);
        $this->assertDatabaseMissing('users', ['email' => 'boss@example.com']);
        $this->assertSame(['User'], $this->roleNames('fine@example.com'));
    }

    #[Test]
    public function it_creates_nobody_when_a_role_is_refused_and_invalid_rows_are_not_skipped(): void
    {
        $admin = $this->createApiOrganizationAdmin(['organization_id' => $this->organization->id]);

        $job = $this->import($admin, ['fine@example.com,Fine,User', 'boss@example.com,Boss,Organization Owner'], ['skip_invalid' => '0']);

        $this->assertSame(BulkImportJob::STATUS_FAILED, $job->status);
        $this->assertDatabaseMissing('users', ['email' => 'fine@example.com']);
        $this->assertDatabaseMissing('users', ['email' => 'boss@example.com']);
    }

    #[Test]
    public function it_refuses_an_unknown_role_and_a_role_of_another_organization(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
        Role::create(['name' => 'Foreign Role', 'guard_name' => 'web', 'organization_id' => $this->createOrganization()->id]);

        $job = $this->import($owner, ['one@example.com,One,No Such Role', 'two@example.com,Two,Foreign Role']);

        $this->assertSame([[2, ['The role does not exist']], [3, ['The role does not exist']]], $this->reasons($job));
        $this->assertDatabaseMissing('users', ['email' => 'one@example.com']);
        $this->assertDatabaseMissing('users', ['email' => 'two@example.com']);
    }

    #[Test]
    public function it_assigns_a_role_of_the_own_organization(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
        Role::create(['name' => 'Support Desk', 'guard_name' => 'web', 'organization_id' => $this->organization->id]);

        $this->import($owner, ['one@example.com,One,Support Desk']);

        $this->assertSame(['Support Desk'], $this->roleNames('one@example.com'));
    }

    #[Test]
    #[TestWith(['Support'])]
    #[TestWith(['support'])]
    public function it_assigns_the_role_with_the_exact_name(string $name): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
        foreach (['support', 'Support'] as $role) {
            Role::create(['name' => $role, 'guard_name' => 'web', 'organization_id' => $this->organization->id]);
        }

        $this->import($owner, ["one@example.com,One,{$name}"]);

        $this->assertSame([$name], $this->roleNames('one@example.com'));
    }

    #[Test]
    public function it_updates_the_name_of_an_existing_user_whatever_role_the_row_names(): void
    {
        $admin = $this->createApiOrganizationAdmin(['organization_id' => $this->organization->id]);
        User::factory()->create(['organization_id' => $this->organization->id, 'email' => 'member@example.com', 'name' => 'Old']);

        $job = $this->import($admin, ['member@example.com,New,Organization Owner', 'fresh@example.com,Fresh,Organization Owner'], ['update_existing' => '1']);

        $this->assertDatabaseHas('users', ['email' => 'member@example.com', 'name' => 'New']);
        $this->assertSame([], $this->roleNames('member@example.com'));
        $this->assertSame([[3, ["You cannot grant the role 'Organization Owner'"]]], $this->reasons($job));
    }

    #[Test]
    public function it_refuses_a_role_that_is_not_text(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
        $json = json_encode([['email' => 'one@example.com', 'name' => 'One', 'role' => ['User']], ['email' => 'two@example.com', 'name' => 'Two']]);

        $job = $this->upload($owner, UploadedFile::fake()->createWithContent('users.json', (string) $json));

        $this->assertSame([['The role does not exist']], array_column($job->errors, 'errors'));
        $this->assertDatabaseHas('users', ['email' => 'two@example.com']);
    }

    /**
     * @param  list<string>  $rows
     * @param  array<string, string>  $options
     */
    private function import(User $creator, array $rows, array $options = []): BulkImportJob
    {
        return $this->upload($creator, UploadedFile::fake()->createWithContent('users.csv', "email,name,role\n".implode("\n", $rows)), $options);
    }

    /**
     * @param  array<string, string>  $options
     */
    private function upload(User $creator, UploadedFile $file, array $options = []): BulkImportJob
    {
        $this->actingAsApiUserWithToken($creator, ['users.manage'])
            ->post('/api/v1/bulk/users/import', ['file' => $file, ...$options], ['Accept' => 'application/json'])
            ->assertCreated();

        return BulkImportJob::sole();
    }

    /**
     * @return list<string>
     */
    private function roleNames(string $email): array
    {
        return Role::whereIn('id', app(UserRoleService::class)->assignedRoleIds(User::where('email', $email)->sole()))->pluck('name')->all();
    }

    /**
     * @return list<array{int, list<string>}>
     */
    private function reasons(BulkImportJob $job): array
    {
        return array_map(fn (array $error): array => [$error['row'], $error['errors']], $job->errors);
    }
}
