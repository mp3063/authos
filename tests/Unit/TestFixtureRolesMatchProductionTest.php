<?php

namespace Tests\Unit;

use Database\Seeders\RolePermissionSeeder;
use PHPUnit\Framework\Attributes\Test;
use ReflectionClass;
use Spatie\Permission\Models\Role;
use Tests\TestCase;

class TestFixtureRolesMatchProductionTest extends TestCase
{
    #[Test]
    public function it_gives_organization_roles_the_production_permissions(): void
    {
        $organization = $this->createUser([], 'Organization Owner')->organization;

        foreach ($organization->getDefaultRoles() as $roleName => $expected) {
            $this->createUser(['organization_id' => $organization->id], $roleName);

            $actual = Role::where('name', $roleName)
                ->where('organization_id', $organization->id)
                ->sole()
                ->permissions->pluck('name')->all();

            $this->assertEqualsCanonicalizing($expected, $actual, $roleName);
        }
    }

    #[Test]
    public function it_gives_global_roles_the_seeder_permissions(): void
    {
        $constants = (new ReflectionClass(RolePermissionSeeder::class))->getConstants();

        $this->createUser([], 'Super Admin');

        $this->assertEqualsCanonicalizing(
            $constants['GLOBAL_PERMISSIONS'],
            $this->globalRolePermissions('Super Admin')
        );
    }

    #[Test]
    public function it_seeds_the_system_administrator_role_from_the_seeder(): void
    {
        $constants = (new ReflectionClass(RolePermissionSeeder::class))->getConstants();

        $this->createUser([], 'Super Admin');

        $this->assertEqualsCanonicalizing(
            $constants['SYSTEM_ADMINISTRATOR_PERMISSIONS'],
            $this->globalRolePermissions('System Administrator')
        );
    }

    private function globalRolePermissions(string $name): array
    {
        return Role::where('name', $name)
            ->whereNull('organization_id')
            ->sole()
            ->permissions->pluck('name')->all();
    }
}
