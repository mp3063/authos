<?php

declare(strict_types=1);

namespace Tests\Integration\Jobs;

use App\Jobs\ProcessAuth0MigrationJob;
use App\Jobs\ProcessOktaMigrationJob;
use App\Models\AccountLockout;
use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\CustomRole;
use App\Models\MigrationJob;
use App\Models\Organization;
use App\Models\SecurityIncident;
use App\Models\User;
use App\Services\Auth0\Auth0Client;
use App\Services\Auth0\DTOs\Auth0OrganizationDTO;
use App\Services\Auth0\Migration\Auth0MigrationService;
use App\Services\Auth0\Migration\ImportResult;
use App\Services\Auth0\Migration\MigrationPlan;
use App\Services\Auth0\Migration\MigrationResult;
use App\Services\Auth0\Migration\RollbackService;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Http;
use Mockery;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class MigrationRollbackTest extends IntegrationTestCase
{
    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create();
    }

    #[Test]
    public function it_rolls_back_only_the_records_the_job_created(): void
    {
        $existingUser = User::factory()->create(['organization_id' => $this->organization->id]);
        $existingApplication = Application::factory()->create(['organization_id' => $this->organization->id]);
        $createdUser = User::factory()->create(['organization_id' => $this->organization->id]);
        $createdApplication = Application::factory()->create(['organization_id' => $this->organization->id]);
        $createdRole = CustomRole::factory()->create(['organization_id' => $this->organization->id]);
        $job = $this->completedJobWithCreatedIds([
            'users' => [$createdUser->id],
            'applications' => [$createdApplication->id],
            'roles' => [$createdRole->id],
        ]);

        $job->rollback();

        $this->assertNotNull(User::find($existingUser->id));
        $this->assertNotNull(Application::find($existingApplication->id));
        $this->assertNull(User::withTrashed()->find($createdUser->id));
        $this->assertNull(Application::find($createdApplication->id));
        $this->assertNull(CustomRole::withTrashed()->find($createdRole->id));
        $this->assertSame('rolled_back', $job->fresh()->status);
    }

    #[Test]
    public function it_does_not_roll_back_records_of_another_organization(): void
    {
        $otherOrganization = Organization::factory()->create();
        $foreignUser = User::factory()->create(['organization_id' => $otherOrganization->id]);
        $job = $this->completedJobWithCreatedIds(['users' => [$foreignUser->id]]);

        $job->rollback();

        $this->assertNotNull(User::find($foreignUser->id));
    }

    #[Test]
    public function it_never_deletes_an_organization_on_rollback(): void
    {
        $recordedOrganization = Organization::factory()->create();
        $job = $this->completedJobWithCreatedIds(['organizations' => [$recordedOrganization->id]]);

        $job->rollback();

        $this->assertNotNull(Organization::withTrashed()->find($recordedOrganization->id));
        $this->assertSame('rolled_back', $job->fresh()->status);
    }

    #[Test]
    public function it_refuses_to_roll_back_a_job_without_recorded_ids(): void
    {
        User::factory()->count(2)->create(['organization_id' => $this->organization->id]);
        $job = MigrationJob::factory()->completed()->create(['organization_id' => $this->organization->id]);
        $userCount = User::count();

        $this->assertThrows(fn () => $job->rollback(), RuntimeException::class);
        $this->assertSame($userCount, User::count());
        $this->assertSame('completed', $job->fresh()->status);
    }

    #[Test]
    public function it_rolls_back_a_failed_job_from_the_ids_it_recorded(): void
    {
        $existingUser = User::factory()->create(['organization_id' => $this->organization->id]);
        $createdUser = User::factory()->create(['organization_id' => $this->organization->id]);
        $job = $this->completedJobWithCreatedIds(['users' => [$createdUser->id]]);
        $job->update(['status' => 'failed']);

        $job->rollback();

        $this->assertNotNull(User::find($existingUser->id));
        $this->assertNull(User::withTrashed()->find($createdUser->id));
        $this->assertSame('rolled_back', $job->fresh()->status);
    }

    #[Test]
    public function it_records_created_ids_for_an_auth0_migration(): void
    {
        $firstUser = User::factory()->create(['organization_id' => $this->organization->id]);
        $secondUser = User::factory()->create(['organization_id' => $this->organization->id]);
        $application = Application::factory()->create(['organization_id' => $this->organization->id]);
        $role = CustomRole::factory()->create(['organization_id' => $this->organization->id]);
        $users = new ImportResult;
        $users->addSuccess('first', $firstUser->id);
        $users->addSuccess('dry-run', null);
        $users->addSuccess('second', $secondUser->id);
        $applications = new ImportResult;
        $applications->addSuccess('app', $application->id);
        $roles = new ImportResult;
        $roles->addSuccess('role', $role->id);
        $this->mockAuth0Migration(new MigrationResult(
            organizations: new ImportResult,
            roles: $roles,
            applications: $applications,
            users: $users,
        ));
        $job = MigrationJob::factory()->create([
            'organization_id' => $this->organization->id,
            'source' => 'auth0',
            'config' => ['tenant_domain' => 'tenant.auth0.com', 'api_token' => 'token'],
        ]);

        (new ProcessAuth0MigrationJob($job))->handle();

        $createdIds = $job->fresh()->migrated_data['created_ids'];
        $this->assertSame([$firstUser->id, $secondUser->id], $createdIds['users']);
        $this->assertSame([$application->id], $createdIds['applications']);
        $this->assertSame([$role->id], $createdIds['roles']);
        $this->assertSame([], $createdIds['organizations']);
    }

    #[Test]
    public function it_records_created_ids_for_an_okta_migration_even_when_it_fails_midway(): void
    {
        Http::fake([
            '*/api/v1/users*' => Http::response([
                $this->oktaUser('okta-1', 'first@okta.test'),
                $this->oktaUser('okta-2', 'second@okta.test'),
            ]),
        ]);
        MigrationJob::updating(function (MigrationJob $job): void {
            if ($job->isDirty('status') && in_array($job->status, ['completed', 'failed'], true)) {
                throw new RuntimeException('Worker lost before the migration finished');
            }
        });
        $job = MigrationJob::factory()->create([
            'organization_id' => $this->organization->id,
            'source' => 'okta',
            'config' => ['okta_domain' => 'tenant.okta.com', 'okta_api_token' => 'token', 'migrate_users' => true],
        ]);

        $this->assertThrows(fn () => (new ProcessOktaMigrationJob($job))->handle(), RuntimeException::class);

        $this->assertSame(
            User::whereIn('email', ['first@okta.test', 'second@okta.test'])->orderBy('id')->pluck('id')->all(),
            $job->fresh()->migrated_data['created_ids']['users'],
        );
    }

    #[Test]
    public function it_does_not_import_organizations_when_migrating_into_a_target_organization(): void
    {
        $plan = new MigrationPlan(organizations: [
            new Auth0OrganizationDTO('org_1', 'remote-one', 'Remote One', [], []),
            new Auth0OrganizationDTO('org_2', 'remote-two', 'Remote Two', [], []),
        ]);
        $service = new Auth0MigrationService(Mockery::mock(Auth0Client::class), $this->organization);
        $organizationCount = Organization::count();

        $result = $service->migrate($plan);

        $this->assertSame($organizationCount, Organization::count());
        $this->assertSame([], $result->organizations->getSuccessfulIds());
        $this->assertSame(0, $result->organizations->getTotalCount());
    }

    #[Test]
    public function it_lets_a_rolled_back_migration_run_again(): void
    {
        $createdUser = User::factory()->create([
            'organization_id' => $this->organization->id,
            'email' => 'imported@example.com',
        ]);
        $createdRole = CustomRole::factory()->create([
            'organization_id' => $this->organization->id,
            'name' => 'imported-role',
        ]);
        $job = $this->completedJobWithCreatedIds([
            'users' => [$createdUser->id],
            'roles' => [$createdRole->id],
        ]);

        $job->rollback();
        $reimportedUser = User::factory()->create([
            'organization_id' => $this->organization->id,
            'email' => 'imported@example.com',
        ]);
        $reimportedRole = CustomRole::factory()->create([
            'organization_id' => $this->organization->id,
            'name' => 'imported-role',
        ]);

        $this->assertNotSame($createdUser->id, $reimportedUser->id);
        $this->assertNotSame($createdRole->id, $reimportedRole->id);
    }

    #[Test]
    public function it_rolls_back_a_user_who_signed_in_and_keeps_the_audit_trail(): void
    {
        $user = $this->importedUserWithTraces();
        $logs = AuthenticationLog::where('user_id', $user->id)->pluck('id');
        $this->assertNotEmpty($logs);

        $this->completedJobWithCreatedIds(['users' => [$user->id]])->rollback();

        $this->assertUserGoneAndTracesKept($user, $logs);
    }

    #[Test]
    public function the_rollback_service_deletes_what_has_log_entries_and_keeps_the_audit_trail(): void
    {
        $user = $this->importedUserWithTraces();
        $logs = AuthenticationLog::where('user_id', $user->id)->pluck('id');
        $this->assertNotEmpty($logs);
        $users = new ImportResult;
        $users->addSuccess('auth0|1', $user->id);
        $application = Application::factory()->create(['organization_id' => $this->organization->id, 'settings' => ['auth0' => ['client_id' => 'client-1']]]);
        $log = AuthenticationLog::factory()->create(['user_id' => null, 'application_id' => $application->id]);
        $applications = new ImportResult;
        $applications->addSuccess('client-1', $application->id);

        (new RollbackService)->rollback(new MigrationResult(users: $users, applications: $applications, roles: new ImportResult, organizations: new ImportResult));

        $this->assertUserGoneAndTracesKept($user, $logs);
        $this->assertDatabaseMissing('applications', ['id' => $application->id]);
        $this->assertDatabaseHas('authentication_logs', ['id' => $log->id, 'application_id' => null]);
    }

    #[Test]
    public function the_roles_an_imported_administrator_made_and_granted_stay(): void
    {
        $imported = User::factory()->create(['organization_id' => $this->organization->id]);
        $colleague = User::factory()->create(['organization_id' => $this->organization->id]);
        $made = CustomRole::factory()->create(['organization_id' => $this->organization->id, 'created_by' => $imported->id]);
        $granted = CustomRole::factory()->create(['organization_id' => $this->organization->id, 'created_by' => $colleague->id]);
        $colleague->customRoles()->attach([$made->id, $granted->id], ['granted_at' => now(), 'granted_by' => $imported->id]);

        $this->completedJobWithCreatedIds(['users' => [$imported->id]])->rollback();

        $this->assertDatabaseMissing('users', ['id' => $imported->id]);
        $this->assertDatabaseHas('custom_roles', ['id' => $made->id, 'created_by' => null]);
        $this->assertEqualsCanonicalizing([$made->id, $granted->id], $colleague->customRoles()->pluck('custom_roles.id')->all());
    }

    #[Test]
    public function it_rolls_back_an_application_with_log_entries_and_keeps_them(): void
    {
        $application = Application::factory()->create(['organization_id' => $this->organization->id]);
        $log = AuthenticationLog::factory()->create(['user_id' => null, 'application_id' => $application->id]);

        $this->completedJobWithCreatedIds(['applications' => [$application->id]])->rollback();

        $this->assertDatabaseMissing('applications', ['id' => $application->id]);
        $this->assertDatabaseHas('authentication_logs', ['id' => $log->id, 'application_id' => null]);
    }

    private function importedUserWithTraces(): User
    {
        $user = User::factory()->create([
            'organization_id' => $this->organization->id,
            'password' => 'Str0ng!Passw0rd#2026',
            'profile' => ['imported_from_auth0' => true],
        ]);
        $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'Str0ng!Passw0rd#2026'])->assertOk();
        SecurityIncident::factory()->create(['user_id' => $user->id, 'organization_id' => $this->organization->id]);
        AccountLockout::factory()->create(['user_id' => $user->id]);

        return $user;
    }

    /**
     * @param  Collection<int, int>  $logs
     */
    private function assertUserGoneAndTracesKept(User $user, Collection $logs): void
    {
        $this->assertDatabaseMissing('users', ['id' => $user->id]);
        $this->assertSame($logs->count(), AuthenticationLog::whereKey($logs)->whereNull('user_id')->count());
        $this->assertDatabaseHas('security_incidents', ['organization_id' => $this->organization->id, 'user_id' => null]);
        $this->assertSame(1, AccountLockout::whereNull('user_id')->count());
    }

    /**
     * @param  array{organizations?: int[], roles?: int[], applications?: int[], users?: int[]}  $createdIds
     */
    private function completedJobWithCreatedIds(array $createdIds): MigrationJob
    {
        return MigrationJob::factory()->completed()->create([
            'organization_id' => $this->organization->id,
            'migrated_data' => [
                'created_ids' => array_merge(
                    ['organizations' => [], 'roles' => [], 'applications' => [], 'users' => []],
                    $createdIds,
                ),
            ],
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function oktaUser(string $id, string $email): array
    {
        return [
            'id' => $id,
            'status' => 'ACTIVE',
            'profile' => ['email' => $email, 'firstName' => 'Okta', 'lastName' => 'User'],
        ];
    }

    private function mockAuth0Migration(MigrationResult $result): void
    {
        $service = Mockery::mock(Auth0MigrationService::class);
        $service->shouldReceive('discover')->once()->andReturn(new MigrationPlan(users: [], applications: [], roles: []));
        $service->shouldReceive('migrate')->once()->andReturn($result);

        $this->app->bind(Auth0Client::class, fn () => Mockery::mock(Auth0Client::class));
        $this->app->bind(Auth0MigrationService::class, fn () => $service);
    }
}
