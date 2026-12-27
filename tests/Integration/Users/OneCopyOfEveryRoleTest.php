<?php

namespace Tests\Integration\Users;

use App\Filament\Resources\PermissionResource\Pages\CreatePermission;
use App\Filament\Resources\RoleResource\Pages\CreateRole;
use App\Filament\Resources\RoleResource\Pages\EditRole;
use App\Filament\Resources\RoleResource\Pages\ListRoles;
use App\Models\AuthenticationLog;
use App\Models\CustomRole;
use App\Models\FailedLoginAttempt;
use App\Models\Organization;
use App\Models\Permission;
use App\Models\Role;
use App\Models\User;
use App\Notifications\IpBlockedNotification;
use App\Notifications\SecurityIncidentAlert;
use App\Services\CacheInvalidationService;
use App\Services\UserRoleService;
use Database\Seeders\RolePermissionSeeder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification;
use Illuminate\Testing\TestResponse;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class OneCopyOfEveryRoleTest extends IntegrationTestCase
{
    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create();
    }

    #[Test]
    public function an_organization_gets_every_default_role_and_permission_once(): void
    {
        $this->seed(RolePermissionSeeder::class);
        $this->artisan('organizations:setup-default-roles')->expectsOutputToContain('for 0 organization(s)')->assertSuccessful();

        $names = Role::where('organization_id', $this->organization->id)->pluck('name')->sort()->values()->all();
        $this->assertSame(collect($this->organization->getDefaultRoles())->keys()->sort()->values()->all(), $names);
        $this->assertSame([], Role::whereNull('organization_id')->pluck('name')->duplicates()->all());
        $this->assertSame([], Permission::whereNull('organization_id')->pluck('name')->duplicates()->all());
        $this->assertSame(['web'], Role::distinct()->pluck('guard_name')->merge(Permission::distinct()->pluck('guard_name'))->unique()->all());
    }

    #[Test]
    public function a_bulk_revoke_takes_away_the_role_given_in_the_panel(): void
    {
        $member = $this->createUser(['organization_id' => $this->organization->id], 'User Manager');
        $this->assertTrue($member->hasOrganizationPermission('users.update'));

        $this->actingAsApiUserWithToken($this->createUser(['organization_id' => $this->organization->id], 'Organization Owner'))
            ->postJson("/api/v1/organizations/{$this->organization->id}/bulk/assign-roles", ['user_ids' => [$member->id], 'role' => 'User Manager', 'action' => 'revoke'])
            ->assertOk()
            ->assertJsonPath('data.success_count', 1);

        $this->assertCount(0, app(UserRoleService::class)->assignedRoleIds($member));
        $this->assertFalse($member->fresh()->hasOrganizationPermission('users.update'));
    }

    #[Test]
    public function a_role_assigned_by_name_is_the_one_of_the_organization(): void
    {
        $member = $this->createUser(['organization_id' => $this->organization->id], 'User');
        Role::create(['name' => 'Auditor', 'guard_name' => 'web', 'organization_id' => null]);
        $global = Role::create(['name' => 'Global Only', 'guard_name' => 'web', 'organization_id' => null]);

        $this->actingAsApiUserWithToken($this->createApiSuperAdmin())
            ->putJson("/api/v1/users/{$member->id}/roles", ['roles' => ['Auditor', 'Global Only']])
            ->assertOk();

        $this->assertEqualsCanonicalizing(
            [$this->organization->roles()->where('name', 'Auditor')->sole()->id, $global->id],
            app(UserRoleService::class)->assignedRoleIds($member)->all()
        );
    }

    #[Test]
    public function a_role_assigned_in_bulk_is_the_one_of_the_organization(): void
    {
        $member = $this->createUser(['organization_id' => $this->organization->id]);
        Role::create(['name' => 'Night Shift', 'guard_name' => 'web', 'organization_id' => null]);
        $own = $this->organization->createRole('Night Shift');

        $this->actingAsApiUserWithToken($this->createApiSuperAdmin())
            ->postJson("/api/v1/organizations/{$this->organization->id}/bulk/assign-roles", ['user_ids' => [$member->id], 'role' => 'Night Shift'])
            ->assertOk();

        $this->assertContains($own->id, app(UserRoleService::class)->assignedRoleIds($member)->all());
    }

    #[Test]
    public function a_bulk_revoke_by_a_super_admin_takes_away_the_global_role_of_the_same_name(): void
    {
        $global = Role::create(['name' => 'Night Shift', 'guard_name' => 'web', 'organization_id' => null]);
        $own = $this->organization->createRole('Night Shift');
        $holdsGlobal = $this->memberWithRoles($global->id);
        $holdsBoth = $this->memberWithRoles($global->id, $own->id);

        $this->bulkRevoke($this->createApiSuperAdmin(), [$holdsGlobal, $holdsBoth], 'Night Shift')
            ->assertJsonPath('data.success_count', 2)
            ->assertJsonPath('data.failed_count', 0);

        $this->assertSame([], app(UserRoleService::class)->assignedRoleIds($holdsGlobal)->all());
        $this->assertSame([], app(UserRoleService::class)->assignedRoleIds($holdsBoth)->all());
    }

    #[Test]
    public function a_bulk_revoke_that_takes_nothing_away_is_reported_as_failed(): void
    {
        $global = Role::create(['name' => 'Night Shift', 'guard_name' => 'web', 'organization_id' => null]);
        $own = $this->organization->createRole('Night Shift');
        $holdsGlobal = $this->memberWithRoles($global->id);
        $holdsOwn = $this->memberWithRoles($own->id);

        $this->bulkRevoke($this->createUser(['organization_id' => $this->organization->id], 'Organization Owner'), [$holdsGlobal, $holdsOwn], 'Night Shift')
            ->assertJsonPath('data.success_count', 1)
            ->assertJsonPath('data.failed_count', 1)
            ->assertJsonPath('data.failed.0.user_id', $holdsGlobal->id);

        $this->assertSame([$global->id], app(UserRoleService::class)->assignedRoleIds($holdsGlobal)->all());
        $this->assertSame([], app(UserRoleService::class)->assignedRoleIds($holdsOwn)->all());
        $this->assertDatabaseMissing('authentication_logs', ['user_id' => $holdsGlobal->id, 'event' => 'bulk_role_assignment']);
        $this->assertDatabaseHas('authentication_logs', ['user_id' => $holdsOwn->id, 'event' => 'bulk_role_assignment']);
    }

    #[Test]
    public function a_bulk_revoke_of_an_unknown_role_fails_and_leaves_the_custom_roles(): void
    {
        $member = $this->memberWithRoles();
        $customRole = CustomRole::factory()->create(['organization_id' => $this->organization->id]);
        $member->customRoles()->attach($customRole, ['granted_at' => now()]);

        $this->bulkRevoke($this->createApiSuperAdmin(), [$member], 'No Such Role', [$customRole->id])->assertJsonPath('data.failed_count', 1);

        $this->assertSame([$customRole->id], $member->customRoles()->pluck('custom_roles.id')->all());
    }

    #[Test]
    public function a_bulk_revoke_leaves_a_role_whose_name_differs_in_case(): void
    {
        $named = $this->organization->createRole('Night Shift');
        $other = $this->organization->createRole('night shift');
        $member = $this->memberWithRoles($named->id, $other->id);

        $this->bulkRevoke($this->createApiSuperAdmin(), [$member], 'Night Shift')->assertJsonPath('data.success_count', 1);

        $this->assertSame([$other->id], app(UserRoleService::class)->assignedRoleIds($member)->all());
    }

    #[Test]
    public function one_member_who_cannot_be_changed_does_not_spoil_a_bulk_assignment(): void
    {
        [$first, $broken, $last] = [$this->memberWithRoles(), $this->memberWithRoles(), $this->memberWithRoles()];
        $this->app->instance(UserRoleService::class, new class(app(CacheInvalidationService::class), $broken->id) extends UserRoleService
        {
            public function __construct(CacheInvalidationService $caches, private readonly int $brokenId)
            {
                parent::__construct($caches);
            }

            public function assignRole(User $user, string $roleId): bool
            {
                return parent::assignRole($user, $roleId) && ($user->id !== $this->brokenId || DB::statement('select * from no_such_table'));
            }
        });

        $this->bulk($this->createApiSuperAdmin(), [$first, $broken, $last], 'Auditor', 'assign')
            ->assertJsonPath('data.success_count', 2)
            ->assertJsonPath('data.failed.0.user_id', $broken->id);

        $this->assertCount(1, app(UserRoleService::class)->assignedRoleIds($first));
        $this->assertCount(0, app(UserRoleService::class)->assignedRoleIds($broken));
        $this->assertCount(1, app(UserRoleService::class)->assignedRoleIds($last));
    }

    #[Test]
    public function the_answer_to_a_bulk_remove_names_it_and_counts_every_member_once(): void
    {
        $member = $this->memberWithRoles($this->organization->createRole('Night Shift')->id);

        $this->bulk($this->createApiSuperAdmin(), [$member, $member], 'Night Shift', 'remove')
            ->assertJsonPath('message', 'Bulk role revoke completed: 1 successful, 0 failed')
            ->assertJsonPath('data.summary.total_assignments', 1)
            ->assertJsonPath('data.summary.success_rate', 100);
    }

    #[Test]
    public function a_role_already_held_is_assigned_without_an_audit_entry(): void
    {
        $role = $this->organization->createRole('Night Shift');
        $holder = $this->memberWithRoles($role->id);
        $other = $this->memberWithRoles();

        $this->bulk($this->createApiSuperAdmin(), [$holder, $other], 'Night Shift', 'assign')->assertJsonPath('data.success_count', 2);

        $this->assertSame([$other->id], AuthenticationLog::where('event', 'bulk_role_assignment')->pluck('user_id')->all());
    }

    #[Test]
    public function a_custom_role_already_held_keeps_who_granted_it(): void
    {
        $granter = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        $customRole = CustomRole::factory()->create(['organization_id' => $this->organization->id]);
        $holder = $this->memberWithRoles();
        $holder->customRoles()->attach($customRole, ['granted_at' => now()->subYear(), 'granted_by' => $granter->id]);
        $other = $this->memberWithRoles();

        $this->actingAsApiUserWithToken($this->createApiSuperAdmin())
            ->postJson("/api/v1/organizations/{$this->organization->id}/bulk/assign-roles", ['user_ids' => [$holder->id, $other->id], 'custom_roles' => [$customRole->id]])
            ->assertOk()->assertJsonPath('data.success_count', 2);

        $this->assertDatabaseHas('user_custom_roles', ['user_id' => $holder->id, 'custom_role_id' => $customRole->id, 'granted_by' => $granter->id]);
        $this->assertDatabaseHas('user_custom_roles', ['user_id' => $other->id, 'custom_role_id' => $customRole->id]);
        $this->assertSame([$other->id], AuthenticationLog::where('event', 'bulk_role_assignment')->pluck('user_id')->all());
    }

    #[Test]
    public function a_role_change_that_cannot_be_recorded_does_not_happen(): void
    {
        [$unrecorded, $other] = [$this->memberWithRoles(), $this->memberWithRoles()];
        AuthenticationLog::creating(fn (AuthenticationLog $entry) => $entry->user_id === $unrecorded->id ? throw new RuntimeException('log is down') : null);

        $this->bulk($this->createApiSuperAdmin(), [$unrecorded, $other], 'Auditor', 'assign')
            ->assertJsonPath('data.success_count', 1)
            ->assertJsonPath('data.failed.*.user_id', [$unrecorded->id]);

        $this->assertCount(0, app(UserRoleService::class)->assignedRoleIds($unrecorded));
        $this->assertCount(1, app(UserRoleService::class)->assignedRoleIds($other));
    }

    #[Test]
    #[TestWith([['abc']])]
    #[TestWith([[['id'], ['id']]])]
    #[TestWith([[null]])]
    public function custom_roles_that_are_no_ids_are_refused(array $customRoles): void
    {
        $id = CustomRole::factory()->create(['organization_id' => $this->organization->id])->id;
        array_walk_recursive($customRoles, function (mixed &$value) use ($id): void {
            $value = $value === 'id' ? $id : $value;
        });

        $this->actingAsApiUserWithToken($this->createApiSuperAdmin())
            ->postJson("/api/v1/organizations/{$this->organization->id}/bulk/assign-roles", ['user_ids' => [$this->memberWithRoles()->id], 'custom_roles' => $customRoles])
            ->assertUnprocessable()->assertJsonValidationErrors('custom_roles.0');
    }

    #[Test]
    public function custom_roles_given_twice_inactive_or_deleted_never_break_a_bulk_change(): void
    {
        [$active, $inactive, $deleted] = CustomRole::factory()->count(3)->create(['organization_id' => $this->organization->id, 'is_active' => true]);
        $member = $this->memberWithRoles();
        $member->customRoles()->attach([$active->id, $inactive->id], ['granted_at' => now()]);
        $inactive->update(['is_active' => false]);
        $deleted->delete();
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        $send = fn (string $action, array $ids): TestResponse => $this->postJson("/api/v1/organizations/{$this->organization->id}/bulk/assign-roles", ['user_ids' => [$member->id], 'custom_roles' => $ids, 'action' => $action]);

        $send('assign', [$inactive->id])->assertUnprocessable()->assertJsonValidationErrors('custom_roles.0');
        $send('assign', [$deleted->id])->assertUnprocessable()->assertJsonValidationErrors('custom_roles.0');
        $send('revoke', [$inactive->id])->assertOk()->assertJsonPath('data.success_count', 1);
        $send('revoke', [$active->id, $active->id])->assertOk()->assertJsonPath('data.success_count', 1);
        $send('assign', [$active->id, "+{$active->id}"])->assertOk()->assertJsonPath('data.success_count', 1);

        $this->assertSame([$active->id], $member->customRoles()->pluck('custom_roles.id')->all());
    }

    #[Test]
    public function every_super_admin_hears_of_an_attack(): void
    {
        Notification::fake();
        $superAdmins = [$this->createSuperAdmin(), $this->createApiSuperAdmin()];
        $bystander = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        FailedLoginAttempt::factory()->count(10)->create(['ip_address' => '127.0.0.1', 'attempted_at' => now()->subMinute()]);

        $this->postJson('/api/v1/auth/login', ['email' => 'nobody@example.com', 'password' => 'wrong']);

        Notification::assertSentTo($superAdmins, IpBlockedNotification::class);
        Notification::assertSentTo($superAdmins, SecurityIncidentAlert::class);
        Notification::assertNothingSentTo($bystander);
    }

    #[Test]
    public function a_default_role_can_be_saved_in_the_panel(): void
    {
        $this->actingAs($this->createSuperAdmin());
        $role = Role::where('organization_id', $this->organization->id)->where('name', 'Auditor')->firstOrFail();

        Livewire::test(EditRole::class, ['record' => $role->id])
            ->assertFormFieldDoesNotExist('guard_name')
            ->fillForm(['permissions' => [$this->organizationPermission('users.read')]])
            ->call('save')
            ->assertHasNoFormErrors();

        $this->assertSame(['users.read'], $role->permissions()->pluck('name')->all());
    }

    #[Test]
    public function the_name_of_a_role_is_unique_within_its_organization_only(): void
    {
        $this->actingAs($this->createSuperAdmin());
        $other = Organization::factory()->create();
        $create = fn (?int $organizationId) => Livewire::test(CreateRole::class)->fillForm(['name' => 'Night Shift', 'organization_id' => $organizationId])->call('create');

        $create($this->organization->id)->assertHasNoFormErrors();
        $create($this->organization->id)->assertHasFormErrors(['name' => 'unique']);
        $create($other->id)->assertHasNoFormErrors();
        $create(null)->assertHasNoFormErrors();
        $create(null)->assertHasFormErrors(['name' => 'unique']);

        $this->assertSame([[$this->organization->id, 'web'], [$other->id, 'web'], [null, 'web']], Role::where('name', 'Night Shift')->orderBy('id')->get()->map(fn (Role $role): array => [$role->organization_id, $role->guard_name])->all());
    }

    #[Test]
    public function the_name_of_a_permission_is_unique_within_its_organization_only(): void
    {
        $this->actingAs($this->createSuperAdmin());
        $create = fn (?int $organizationId) => Livewire::test(CreatePermission::class)->fillForm(['name' => 'reports.read', 'organization_id' => $organizationId])->call('create');

        $create($this->organization->id)->assertHasNoFormErrors();
        $create($this->organization->id)->assertHasFormErrors(['name' => 'unique']);
        $create(Organization::factory()->create()->id)->assertHasNoFormErrors();
    }

    #[Test]
    public function the_lists_show_a_role_once(): void
    {
        $member = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');

        $this->assertSame([], $this->organization->getAvailableRoles()->pluck('name')->duplicates()->all());
        $this->actingAs($this->createSuperAdmin());
        Livewire::test(ListRoles::class)
            ->filterTable('organization_id', $this->organization->id)
            ->assertCountTableRecords(count($this->organization->getDefaultRoles()))
            ->assertTableColumnDoesNotExist('guard_name');
        $this->app['auth']->forgetGuards();
        $this->assertSame(['Organization Owner'], collect($this->actingAsApiUserWithToken($member)->getJson("/api/v1/users/{$member->id}/roles")->assertOk()->json('data.data'))->pluck('name')->all());
    }

    #[Test]
    public function a_role_given_through_the_api_is_the_one_from_the_panel(): void
    {
        $role = Role::where('organization_id', $this->organization->id)->where('name', 'Auditor')->firstOrFail();
        $member = User::factory()->create(['organization_id' => $this->organization->id]);

        $this->actingAsApiUserWithToken($this->createUser(['organization_id' => $this->organization->id], 'Organization Owner'))
            ->putJson("/api/v1/users/{$member->id}/roles", ['roles' => ['Auditor']])
            ->assertOk();

        $this->assertSame([$role->id], app(UserRoleService::class)->assignedRoleIds($member)->all());
    }

    private function memberWithRoles(int ...$roleIds): User
    {
        $member = User::factory()->create(['organization_id' => $this->organization->id]);
        foreach ($roleIds as $roleId) {
            app(UserRoleService::class)->assignRole($member, (string) $roleId);
        }

        return $member;
    }

    /**
     * @param  list<User>  $members
     * @param  list<int>  $customRoleIds
     */
    private function bulkRevoke(User $caller, array $members, string $role, array $customRoleIds = []): TestResponse
    {
        return $this->bulk($caller, $members, $role, 'revoke', $customRoleIds);
    }

    /**
     * @param  list<User>  $members
     * @param  list<int>  $customRoleIds
     */
    private function bulk(User $caller, array $members, string $role, string $action, array $customRoleIds = []): TestResponse
    {
        return $this->actingAsApiUserWithToken($caller)
            ->postJson("/api/v1/organizations/{$this->organization->id}/bulk/assign-roles", ['user_ids' => array_column($members, 'id'), 'role' => $role, 'action' => $action, ...($customRoleIds === [] ? [] : ['custom_roles' => $customRoleIds])])
            ->assertOk();
    }

    private function organizationPermission(string $name): int
    {
        return Permission::where('organization_id', $this->organization->id)->where('name', $name)->firstOrFail()->id;
    }
}
