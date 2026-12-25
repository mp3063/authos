<?php

namespace Tests\Integration\Models;

use App\Models\Organization;
use App\Models\Permission;
use App\Models\Role;
use App\Models\User;
use App\Services\UserRoleService;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\PermissionRegistrar;
use Tests\Integration\IntegrationTestCase;

class MergeRoleGuardsMigrationTest extends IntegrationTestCase
{
    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create();
        DB::table('roles')->delete();
        DB::table('permissions')->delete();
    }

    #[Test]
    public function equal_copies_become_one_and_every_member_keeps_the_role(): void
    {
        $web = $this->role('Editor', 'web', ['users.read', 'users.update']);
        $api = $this->role('Editor', 'api', ['users.read', 'users.update']);
        [$onWeb, $onApi, $onBoth] = [$this->member($web), $this->member($api), $this->member($web, $api)];

        $this->migrate();
        $this->migrate();

        $this->assertSame([$web->id], Role::pluck('id')->all());
        $this->assertSame(['web'], Permission::distinct()->pluck('guard_name')->all());
        $this->assertSame(2, Permission::count());
        foreach ([$onWeb, $onApi, $onBoth] as $member) {
            $this->assertSame([$web->id], app(UserRoleService::class)->assignedRoleIds($member)->all());
            $this->assertHolds(['users.read', 'users.update'], $member);
        }
        $this->assertSame([$this->organization->id], DB::table('model_has_roles')->distinct()->pluck('organization_id')->map(fn ($id): int => (int) $id)->all());
    }

    #[Test]
    public function copies_with_different_permissions_stay_apart_and_are_named(): void
    {
        Log::spy();
        $web = $this->role('User Manager', 'web', ['users.read']);
        $api = $this->role('User Manager', 'api', ['users.read', 'users.delete']);
        $this->role('User Manager (API)', 'web', []);
        [$onWeb, $onApi] = [$this->member($web), $this->member($api)];

        $this->migrate();
        $this->migrate();

        $this->assertSame(['User Manager', 'User Manager (API 2)'], [$web->fresh()->name, $api->fresh()->name]);
        $this->assertSame('web', $api->fresh()->guard_name);
        $this->assertHolds(['users.read'], $onWeb);
        $this->assertHolds(['users.delete', 'users.read'], $onApi);
        Log::shouldHaveReceived('warning')->once()->withArgs(fn (string $message): bool => str_contains($message, 'User Manager (API 2)'));
    }

    #[Test]
    public function a_role_and_a_permission_that_exist_only_for_the_api_move_over(): void
    {
        $role = $this->role('Reporter', 'api', ['reports.read']);
        $member = $this->member($role);

        $this->migrate();

        $this->assertSame(['Reporter', 'web'], [$role->fresh()->name, $role->fresh()->guard_name]);
        $this->assertHolds(['reports.read'], $member);
    }

    #[Test]
    public function permissions_given_directly_are_kept(): void
    {
        $member = $this->member();
        $web = $this->permission('users.read', 'web');
        $api = $this->permission('users.read', 'api');
        $this->permission('users.update', 'web');
        $apiOnly = $this->permission('users.delete', 'api');
        foreach ([$web, $api, $apiOnly] as $permission) {
            DB::table('model_has_permissions')->insert(['permission_id' => $permission->id, 'model_type' => $member->getMorphClass(), 'model_id' => $member->id, 'organization_id' => $this->organization->id]);
        }

        $this->migrate();

        $this->assertHolds(['users.delete', 'users.read'], $member);
        $this->assertSame(2, DB::table('model_has_permissions')->count());
    }

    #[Test]
    public function copies_in_two_organizations_do_not_mix(): void
    {
        $other = Organization::factory()->create();
        DB::table('roles')->where('organization_id', $other->id)->delete();
        DB::table('permissions')->where('organization_id', $other->id)->delete();
        $here = $this->role('Editor', 'web', ['users.read']);
        $there = $this->role('Editor', 'api', ['users.read'], $other->id);

        $this->migrate();

        $this->assertSame([$here->id => $this->organization->id, $there->id => $other->id], Role::orderBy('id')->pluck('organization_id', 'id')->all());
    }

    #[Test]
    public function global_roles_are_merged_and_a_super_admin_stays_one_even_when_the_copies_differ(): void
    {
        $web = $this->role('Super Admin', 'web', ['users.read'], null);
        $api = $this->role('Super Admin', 'api', ['users.read', 'oauth.manage'], null);
        $this->role('System Administrator', 'web', ['admin.access'], null);
        $system = $this->role('System Administrator', 'api', ['admin.access'], null);
        [$superAdmin, $administrator] = [$this->member($api), $this->member($system)];

        $this->migrate();

        $this->assertTrue($superAdmin->fresh()->isSuperAdmin());
        $this->assertSame([$web->id], app(UserRoleService::class)->assignedRoleIds($superAdmin)->all());
        $this->assertSame(['Super Admin', 'System Administrator'], Role::orderBy('name')->pluck('name')->all());
        $this->assertHolds(['admin.access'], $administrator);
        $this->assertFalse($administrator->fresh()->isSuperAdmin());
    }

    #[Test]
    public function the_link_without_an_organization_wins_when_a_user_holds_both_copies(): void
    {
        $web = $this->role('Super Admin', 'web', [], null);
        $api = $this->role('Super Admin', 'api', [], null);
        $superAdmin = $this->member();
        foreach ([[$web, $this->organization->id], [$api, null]] as [$role, $organizationId]) {
            DB::table('model_has_roles')->insert(['role_id' => $role->id, 'model_type' => $superAdmin->getMorphClass(), 'model_id' => $superAdmin->id, 'organization_id' => $organizationId]);
        }

        $this->migrate();

        $this->assertTrue($superAdmin->fresh()->isSuperAdmin());
        $this->assertSame(1, DB::table('model_has_roles')->count());
    }

    private function migrate(): void
    {
        (require database_path('migrations/2026_12_25_100000_merge_role_guards.php'))->up();
        app(PermissionRegistrar::class)->forgetCachedPermissions();
    }

    /**
     * @param  list<string>  $permissions
     */
    private function role(string $name, string $guard, array $permissions, int|false|null $organizationId = false): Role
    {
        $organizationId = $organizationId === false ? $this->organization->id : $organizationId;
        $id = DB::table('roles')->insertGetId(['name' => $name, 'guard_name' => $guard, 'organization_id' => $organizationId]);

        foreach ($permissions as $permission) {
            DB::table('role_has_permissions')->insert(['role_id' => $id, 'permission_id' => $this->permission($permission, $guard, $organizationId)->id]);
        }

        return Role::findOrFail($id);
    }

    private function permission(string $name, string $guard, int|false|null $organizationId = false): Permission
    {
        return Permission::query()->firstOrCreate(['name' => $name, 'guard_name' => $guard, 'organization_id' => $organizationId === false ? $this->organization->id : $organizationId]);
    }

    private function member(Role ...$roles): User
    {
        $member = User::factory()->create(['organization_id' => $this->organization->id]);

        foreach ($roles as $role) {
            app(UserRoleService::class)->assignRole($member, (string) $role->id);
        }

        return $member;
    }

    /**
     * @param  list<string>  $permissions
     */
    private function assertHolds(array $permissions, User $member): void
    {
        $this->assertSame($permissions, $member->fresh()->organizationPermissionNames()->sort()->values()->all());
    }
}
