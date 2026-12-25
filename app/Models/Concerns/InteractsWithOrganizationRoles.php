<?php

namespace App\Models\Concerns;

use App\Models\CustomRole;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Facades\DB;
use Spatie\Permission\Exceptions\RoleDoesNotExist;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

trait InteractsWithOrganizationRoles
{
    public function customRoles(): BelongsToMany
    {
        return $this->belongsToMany(CustomRole::class, 'user_custom_roles')
            ->withPivot(['granted_at', 'granted_by'])
            ->withTimestamps();
    }

    /**
     * Check if user has a permission via CustomRole
     */
    public function hasCustomPermission(string $permission): bool
    {
        return $this->customRoles()
            ->where('is_active', true)
            ->where('custom_roles.organization_id', $this->organization_id)
            ->get()
            ->contains(fn (CustomRole $role) => $role->hasPermission($permission));
    }

    /**
     * Set the organization context for permission/role operations
     */
    public function setPermissionsTeamId($organizationId = null): void
    {
        $this->permissionsTeamId = $organizationId ?? $this->organization_id;
    }

    /**
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeWithRoleInOrganization(Builder $query, string $role, int $organizationId): Builder
    {
        return $query->whereIn($this->getQualifiedKeyName(), DB::table('model_has_roles')
            ->join('roles', 'roles.id', '=', 'model_has_roles.role_id')
            ->where('model_has_roles.model_type', $this->getMorphClass())
            ->where('roles.name', $role)
            ->where(fn (QueryBuilder $roles) => $roles->whereNull('roles.organization_id')->orWhere('roles.organization_id', $organizationId))
            ->where(fn (QueryBuilder $assignments) => $assignments->where('model_has_roles.organization_id', $organizationId)
                ->orWhere(fn (QueryBuilder $global) => $global->whereNull('model_has_roles.organization_id')->whereNull('roles.organization_id')))
            ->select('model_has_roles.model_id'));
    }

    /**
     * Get roles for a specific organization
     */
    public function getOrganizationRoles($organizationId = null)
    {
        $orgId = $organizationId ?? $this->organization_id;

        return $this->roles()
            ->where(function ($query) use ($orgId) {
                $query->where('roles.organization_id', $orgId)
                    ->orWhereNull('roles.organization_id'); // Include global roles
            })
            ->get();
    }

    /**
     * Get permissions for a specific organization
     */
    public function getOrganizationPermissions($organizationId = null)
    {
        $orgId = $organizationId ?? $this->organization_id;

        // Get permissions from roles
        $rolePermissions = $this->getOrganizationRoles($orgId)
            ->flatMap(fn ($role) => $role->permissions);

        // Get direct permissions
        $directPermissions = $this->permissions()
            ->where(function ($query) use ($orgId) {
                $query->where('permissions.organization_id', $orgId)
                    ->orWhereNull('permissions.organization_id'); // Include global permissions
            })
            ->get();

        return $rolePermissions->merge($directPermissions)->unique('id');
    }

    /**
     * Check if user has a role within their organization
     */
    public function hasOrganizationRole($role, $organizationId = null): bool
    {
        $orgId = $organizationId ?? $this->organization_id;
        $this->setPermissionsTeamId($orgId);

        return $this->hasRole($role);
    }

    /**
     * Assign role to user within organization context
     */
    public function assignOrganizationRole($role, $organizationId = null): void
    {
        $orgId = $organizationId ?? $this->organization_id;

        // Find the role within the organization context
        $roleModel = Role::where('name', $role)
            ->where('organization_id', $orgId)
            ->first();

        if (! $roleModel) {
            throw new RoleDoesNotExist("Role '$role' does not exist for organization $orgId");
        }

        // Attach the role with organization context
        $this->roles()->attach($roleModel->id, ['organization_id' => $orgId]);
    }

    /**
     * Assign a global role to user (bypasses organization context)
     */
    public function assignGlobalRole($role): void
    {
        // For global roles, we directly assign without organization context
        $this->roles()->attach(
            Role::where('name', $role)
                ->whereNull('organization_id')
                ->first()
        );
    }

    /**
     * Remove role from user within organization context
     */
    public function removeOrganizationRole($role, $organizationId = null): void
    {
        $orgId = $organizationId ?? $this->organization_id;
        $this->setPermissionsTeamId($orgId);

        $this->removeRole($role);
    }

    /**
     * Check if user has global system roles
     */
    public function hasGlobalRole($role): bool
    {
        // Temporarily clear team context to check global roles
        $registrar = app(PermissionRegistrar::class);
        $registrarTeamId = $registrar->getPermissionsTeamId();

        // Clear team context
        $this->setPermissionsTeamId(null);
        $registrar->setPermissionsTeamId(null);

        try {
            $hasRole = $this->roles()->where('roles.name', $role)->whereNull('roles.organization_id')->exists();
        } finally {
            // Restore original team context
            $this->setPermissionsTeamId($registrarTeamId);
            $registrar->setPermissionsTeamId($registrarTeamId);
        }

        return $hasRole;
    }

    /**
     * Check if user is a super admin (global role)
     */
    public function isSuperAdmin(): bool
    {
        return $this->hasGlobalRole('Super Admin');
    }

    /**
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeNotSuperAdmin(Builder $query): Builder
    {
        return $query->whereNotIn($this->getQualifiedKeyName(), $this->superAdminIds());
    }

    /**
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeSuperAdmin(Builder $query): Builder
    {
        return $query->whereIn($this->getQualifiedKeyName(), $this->superAdminIds());
    }

    private function superAdminIds(): QueryBuilder
    {
        return DB::table('model_has_roles')
            ->join('roles', 'roles.id', '=', 'model_has_roles.role_id')
            ->where('model_has_roles.model_type', $this->getMorphClass())
            ->whereNull('model_has_roles.organization_id')
            ->whereNull('roles.organization_id')
            ->where('roles.name', 'Super Admin')
            ->select('model_has_roles.model_id');
    }
}
