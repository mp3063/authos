<?php

namespace Tests\Integration\Organizations;

use App\Models\Role;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\Models\Permission;
use Tests\Integration\IntegrationTestCase;

class OrganizationDefaultRolesTest extends IntegrationTestCase
{
    #[Test]
    public function a_new_organizations_owner_role_can_assign_roles(): void
    {
        $organization = $this->createOrganization();

        $this->assertTrue($this->ownerRole($organization->id)->hasPermissionTo('roles.assign'));
    }

    #[Test]
    public function the_backfill_grants_roles_assign_to_existing_owner_roles(): void
    {
        $organization = $this->createOrganization();
        $ownerRole = $this->ownerRole($organization->id);
        $ownerRole->permissions()->detach(
            Permission::where('name', 'roles.assign')->where('organization_id', $organization->id)->pluck('id')
        );
        $ownerRole->forgetCachedPermissions();

        (require database_path('migrations/2026_10_07_173604_grant_roles_assign_to_organization_owners.php'))->up();

        $this->assertTrue($this->ownerRole($organization->id)->fresh()->hasPermissionTo('roles.assign'));
    }

    #[Test]
    public function a_new_organizations_owner_and_admin_roles_grant_admin_access(): void
    {
        $organization = $this->createOrganization();

        foreach (['Organization Owner', 'Organization Admin'] as $roleName) {
            $this->assertTrue($this->organizationRole($organization->id, $roleName)->permissions()->where('name', 'admin.access')->exists());
        }
    }

    #[Test]
    public function the_backfill_grants_admin_access_to_existing_owner_and_admin_roles(): void
    {
        $organization = $this->createOrganization();
        foreach (['Organization Owner', 'Organization Admin'] as $roleName) {
            $role = $this->organizationRole($organization->id, $roleName);
            $role->permissions()->detach(
                Permission::where('name', 'admin.access')->where('organization_id', $organization->id)->pluck('id')
            );
            $role->forgetCachedPermissions();
        }

        $backfill = require database_path('migrations/2026_10_12_213618_grant_admin_access_to_organization_owners_and_admins.php');
        $backfill->up();
        $backfill->up();

        foreach (['Organization Owner', 'Organization Admin'] as $roleName) {
            $role = $this->organizationRole($organization->id, $roleName)->fresh();
            $this->assertSame(1, $role->permissions()->where('name', 'admin.access')->count());
        }
        $this->assertFalse($this->organizationRole($organization->id, 'Organization Member')->permissions()->where('name', 'admin.access')->exists());
    }

    private function ownerRole(int $organizationId): Role
    {
        return $this->organizationRole($organizationId, 'Organization Owner');
    }

    private function organizationRole(int $organizationId, string $name): Role
    {
        return Role::where('name', $name)
            ->where('organization_id', $organizationId)
            ->firstOrFail();
    }
}
