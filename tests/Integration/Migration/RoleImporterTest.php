<?php

namespace Tests\Integration\Migration;

use App\Models\CustomRole;
use App\Models\Organization;
use App\Services\Auth0\DTOs\Auth0RoleDTO;
use App\Services\Auth0\Migration\Importers\RoleImporter;
use App\Services\Auth0\Migration\ImportResult;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\Models\Permission;
use Tests\Integration\IntegrationTestCase;

class RoleImporterTest extends IntegrationTestCase
{
    #[Test]
    public function it_imports_an_auth0_role_with_mapped_permissions(): void
    {
        $organization = Organization::factory()->create();
        $permissionsBefore = Permission::count();

        $result = (new RoleImporter($organization))->import([Auth0RoleDTO::fromArray([
            'id' => 'rol_support',
            'name' => 'Support',
            'description' => 'Support staff',
            'permissions' => [
                ['permission_name' => 'users:read'],
                ['permission_name' => 'users:write'],
                ['permission_name' => 'applications:manage'],
                ['permission_name' => 'invoices:read'],
            ],
        ])]);

        $this->assertSame(1, $result->successful);
        $role = CustomRole::where('name', 'Support')->sole();
        $this->assertEqualsCanonicalizing([
            'users.read', 'users.create',
            'applications.create', 'applications.read', 'applications.update', 'applications.delete',
        ], $role->permissions);
        $this->assertSame($permissionsBefore, Permission::count());
    }

    #[Test]
    public function it_maps_permissions_written_action_first(): void
    {
        $organization = Organization::factory()->create();

        $this->importRole($organization, ['read:users', 'write:users', 'manage:applications', 'assign:roles', 'read:invoices', 'offline_access']);

        $this->assertEqualsCanonicalizing([
            'users.read', 'users.create',
            'applications.create', 'applications.read', 'applications.update', 'applications.delete',
            'roles.assign',
        ], CustomRole::where('name', 'Support')->sole()->permissions);
    }

    #[Test]
    public function it_is_not_blocked_by_a_role_of_another_organization(): void
    {
        CustomRole::factory()->create(['name' => 'Support', 'organization_id' => Organization::factory()->create()->id]);
        $organization = Organization::factory()->create();

        $result = $this->importRole($organization, ['read:users']);

        $this->assertSame(1, $result->successful);
        $this->assertDatabaseHas('custom_roles', ['name' => 'Support', 'organization_id' => $organization->id]);
    }

    #[Test]
    public function it_skips_a_role_the_organization_already_has(): void
    {
        $organization = Organization::factory()->create();
        CustomRole::factory()->create(['name' => 'Support', 'organization_id' => $organization->id]);

        $result = $this->importRole($organization, ['read:users']);

        $this->assertSame(0, $result->successful);
        $this->assertSame(1, $result->skipped);
    }

    /**
     * @param  array<int, string>  $permissions
     */
    private function importRole(Organization $organization, array $permissions): ImportResult
    {
        return (new RoleImporter($organization))->import([Auth0RoleDTO::fromArray([
            'id' => 'rol_support',
            'name' => 'Support',
            'permissions' => array_map(fn (string $name): array => ['permission_name' => $name], $permissions),
        ])]);
    }
}
