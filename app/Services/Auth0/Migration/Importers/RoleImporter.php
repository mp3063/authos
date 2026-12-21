<?php

declare(strict_types=1);

namespace App\Services\Auth0\Migration\Importers;

use App\Models\CustomRole;
use App\Models\Organization;
use App\Models\Role;
use App\Services\Auth0\DTOs\Auth0RoleDTO;
use App\Services\Auth0\Migration\ImportResult;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;

class RoleImporter
{
    private const array ACTIONS = ['read', 'create', 'update', 'delete', 'write', 'manage', 'assign', 'export'];

    public function __construct(
        private ?Organization $defaultOrganization = null,
    ) {}

    /**
     * Import roles from Auth0
     *
     * @param  array<int, Auth0RoleDTO>  $auth0Roles
     */
    public function import(array $auth0Roles, bool $dryRun = false): ImportResult
    {
        $result = new ImportResult;

        foreach ($auth0Roles as $auth0Role) {
            try {
                // Skip system roles (they already exist in our system)
                if ($auth0Role->isSystemRole()) {
                    $result->addSkipped("Skipping system role: {$auth0Role->name}");

                    continue;
                }

                // Check if role already exists
                if ($this->roleExists($auth0Role->name)) {
                    $result->addSkipped("Role with name {$auth0Role->name} already exists");

                    continue;
                }

                if ($dryRun) {
                    $result->addSuccess($auth0Role, null);

                    continue;
                }

                // Import role
                $role = $this->importRole($auth0Role);

                $result->addSuccess($auth0Role, $role->id);
            } catch (\Throwable $e) {
                $result->addFailure($auth0Role, $e);
            }
        }

        return $result;
    }

    /**
     * Import a single role
     */
    private function importRole(Auth0RoleDTO $auth0Role): CustomRole
    {
        return DB::transaction(function () use ($auth0Role) {
            // Create custom role
            $role = CustomRole::create([
                'name' => $auth0Role->name,
                'description' => $auth0Role->description,
                'organization_id' => $this->getOrganizationId(),
            ]);

            // Import permissions
            $this->importPermissions($role, $auth0Role);

            return $role;
        });
    }

    /**
     * Import role permissions
     */
    private function importPermissions(CustomRole $role, Auth0RoleDTO $auth0Role): void
    {
        $permissions = array_merge(...array_map($this->mapPermission(...), $auth0Role->getPermissionNames()));

        $role->syncPermissions(array_values(array_intersect(CustomRole::getAvailablePermissions(), $permissions)));
    }

    /**
     * Map an Auth0 permission such as "read:users" or "users:read" to our permission names
     *
     * @return array<int, string>
     */
    private function mapPermission(string $auth0Permission): array
    {
        [$resource, $action] = [...explode(':', $auth0Permission, 2), ''];

        if (in_array($resource, self::ACTIONS, true)) {
            [$resource, $action] = [$action, $resource];
        }

        return match ($action) {
            'write' => ["{$resource}.create"],
            'manage' => ["{$resource}.create", "{$resource}.read", "{$resource}.update", "{$resource}.delete"],
            default => ["{$resource}.{$action}"],
        };
    }

    /**
     * Check if role exists
     */
    private function roleExists(string $name): bool
    {
        $organizationId = $this->getOrganizationId();

        return CustomRole::withTrashed()->where('name', $name)->where('organization_id', $organizationId)->exists()
            || Role::where('name', $name)
                ->where(fn (Builder $query): Builder => $query->whereNull('organization_id')->orWhere('organization_id', $organizationId))
                ->exists();
    }

    /**
     * Get organization ID for imported roles
     */
    private function getOrganizationId(): ?int
    {
        return $this->defaultOrganization?->id;
    }

    /**
     * Set default organization for imported roles
     */
    public function setDefaultOrganization(Organization $organization): void
    {
        $this->defaultOrganization = $organization;
    }
}
