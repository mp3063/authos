<?php

namespace Tests\Integration\Users;

use App\Filament\Resources\UserResource\Pages\EditUser;
use App\Models\CustomRole;
use App\Models\Permission;
use App\Models\Role;
use App\Models\User;
use App\Services\UserRoleService;
use Illuminate\Support\Facades\DB;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\PermissionRegistrar;
use Tests\Integration\IntegrationTestCase;

class MovedUserRolesTest extends IntegrationTestCase
{
    private User $previousOwner;

    private User $owner;

    private User $member;

    private CustomRole $foreignCustomRole;

    protected function setUp(): void
    {
        parent::setUp();

        $this->previousOwner = $this->createApiOrganizationOwner();
        $this->owner = $this->createApiOrganizationOwner();
        $this->member = $this->createApiOrganizationAdmin(['organization_id' => $this->previousOwner->organization_id]);
        $this->foreignCustomRole = CustomRole::factory()->create(['organization_id' => $this->previousOwner->organization_id, 'permissions' => ['users.read']]);
        $this->member->customRoles()->attach($this->foreignCustomRole, ['granted_at' => now()]);
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function destinations(): array
    {
        return ['another organization' => [true], 'no organization' => [false]];
    }

    #[Test]
    #[DataProvider('destinations')]
    public function moving_back_does_not_restore_what_the_user_held_before(bool $toAnotherOrganization): void
    {
        $this->grantInTeam($this->previousOwner->organization_id, 'webhooks.read');
        $this->assertTrue($this->member->fresh()->hasOrganizationPermission('users.read'));
        $this->assertTrue($this->member->fresh()->hasOrganizationPermission('webhooks.read'));

        $this->member->update(['organization_id' => $toAnotherOrganization ? $this->owner->organization_id : null]);
        $this->member->update(['organization_id' => $this->previousOwner->organization_id]);

        $this->assertSame([], $this->member->fresh()->organizationPermissionNames()->all());
        $this->assertSame([], app(UserRoleService::class)->assignedRoleIds($this->member)->all());
        $this->assertSame(0, $this->member->customRoles()->count());
    }

    #[Test]
    public function moving_keeps_global_roles_and_the_grants_of_the_new_organization(): void
    {
        $newRole = Role::where('organization_id', $this->owner->organization_id)->where('guard_name', 'api')->where('name', 'Organization Owner')->sole();
        $newCustomRole = CustomRole::factory()->create(['organization_id' => $this->owner->organization_id]);
        $superAdminRole = $this->assignedRolesNamed($this->createApiSuperAdmin(), 'Super Admin')->sole();
        app(UserRoleService::class)->assignRole($this->member, (string) $newRole->id);
        app(UserRoleService::class)->assignRole($this->member, (string) $superAdminRole->id);
        $this->member->customRoles()->attach($newCustomRole, ['granted_at' => now()]);
        $inNewTeam = Permission::create(['name' => 'archive.read', 'guard_name' => 'web']);
        $ofNewOrganization = Permission::create(['name' => 'archive.update', 'guard_name' => 'web', 'organization_id' => $this->owner->organization_id]);
        $this->grantInTeam($this->owner->organization_id, 'archive.read');
        $this->grantInTeam(null, 'archive.update');

        $this->member->update(['organization_id' => $this->owner->organization_id]);

        $this->assertEqualsCanonicalizing([$newRole->id, $superAdminRole->id], app(UserRoleService::class)->assignedRoleIds($this->member)->all());
        $this->assertSame([$newCustomRole->id], $this->member->customRoles()->pluck('custom_roles.id')->all());
        $this->assertEqualsCanonicalizing([$inNewTeam->id, $ofNewOrganization->id], DB::table('model_has_permissions')->where('model_id', $this->member->id)->pluck('permission_id')->all());
    }

    #[Test]
    public function a_global_role_granted_inside_the_previous_organization_does_not_survive_the_move(): void
    {
        $globalRole = Role::create(['name' => 'Global helper', 'guard_name' => 'api', 'organization_id' => null]);
        $this->member->roles()->attach($globalRole, ['organization_id' => $this->previousOwner->organization_id]);

        $this->member->update(['organization_id' => $this->owner->organization_id]);

        $this->assertDatabaseMissing('model_has_roles', ['model_id' => $this->member->id, 'role_id' => $globalRole->id]);
    }

    #[Test]
    #[DataProvider('destinations')]
    public function permissions_granted_in_the_panel_do_not_survive_the_move(bool $toAnotherOrganization): void
    {
        $own = Permission::create(['name' => 'archive.read', 'guard_name' => 'web', 'organization_id' => $this->previousOwner->organization_id]);
        $global = Permission::create(['name' => 'archive.update', 'guard_name' => 'web']);
        $this->actingAs($this->createSuperAdmin());
        Livewire::test(EditUser::class, ['record' => $this->member->id])->fillForm(['permissions' => [$own->id, $global->id]])->call('save')->assertHasNoFormErrors();
        $this->assertDatabaseCount('model_has_permissions', 2);

        $this->member->update(['organization_id' => $toAnotherOrganization ? $this->owner->organization_id : null]);

        $this->assertDatabaseEmpty('model_has_permissions');
    }

    #[Test]
    public function the_previous_organization_no_longer_sees_the_user_and_the_role_can_be_deleted(): void
    {
        $this->member->update(['organization_id' => $this->owner->organization_id, 'email' => 'after@example.com']);
        $this->actingAsApiUserWithToken($this->previousOwner);
        $url = "/api/v1/organizations/{$this->previousOwner->organization_id}/custom-roles/{$this->foreignCustomRole->id}";

        $this->getJson($url)->assertOk()->assertDontSee('after@example.com');
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin())->deleteJson($url)->assertSuccessful();

        $this->assertSoftDeleted($this->foreignCustomRole);
    }

    #[Test]
    public function changing_something_else_keeps_the_roles(): void
    {
        $this->member->update(['name' => 'Only a new name']);

        $this->assertTrue($this->member->fresh()->hasOrganizationPermission('users.read'));
        $this->assertSame(1, $this->member->customRoles()->count());
    }

    private function grantInTeam(?int $organizationId, string $permission): void
    {
        app(PermissionRegistrar::class)->setPermissionsTeamId($organizationId);
        $this->member->givePermissionTo($permission);
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
    }
}
