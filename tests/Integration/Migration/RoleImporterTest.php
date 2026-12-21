<?php

namespace Tests\Integration\Migration;

use App\Models\CustomRole;
use App\Models\Organization;
use App\Services\Auth0\DTOs\Auth0RoleDTO;
use App\Services\Auth0\Migration\Importers\RoleImporter;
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
}
