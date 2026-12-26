<?php

namespace App\Services;

use App\Models\CustomRole;
use App\Models\Permission;
use App\Models\Role;
use App\Models\User;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection as EloquentCollection;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Rules\Exists;
use Illuminate\Validation\ValidationException;
use Spatie\Permission\PermissionRegistrar;

class UserRoleService
{
    public function __construct(private readonly CacheInvalidationService $caches) {}

    /**
     * Roles the editor may grant to or revoke from a member of the organization.
     *
     * @return EloquentCollection<int, Role>
     */
    public function manageableRoles(User $editor, ?int $organizationId): EloquentCollection
    {
        return Role::query()
            ->where(fn (Builder $query) => $this->scopeToAssignableRoles($query, $editor, $organizationId))
            ->get()
            ->filter(fn (Role $role) => $this->roleChangeDenial($editor, null, new EloquentCollection([$role])) === null)
            ->values();
    }

    /**
     * @return Collection<int, int>
     */
    public function assignedRoleIds(User $user): Collection
    {
        return DB::table('model_has_roles')
            ->where('model_type', $user->getMorphClass())
            ->where('model_id', $user->id)
            ->pluck('role_id')
            ->map(fn ($id) => (int) $id);
    }

    /**
     * The user's assigned roles that are global or belong to the organization.
     *
     * @return Collection<int, int>
     */
    public function assignedRoleIdsInOrganization(User $user, ?int $organizationId): Collection
    {
        return DB::table('model_has_roles')
            ->join('roles', 'roles.id', '=', 'model_has_roles.role_id')
            ->where('model_has_roles.model_type', $user->getMorphClass())
            ->where('model_has_roles.model_id', $user->id)
            ->where(fn (QueryBuilder $query) => $query
                ->whereNull('roles.organization_id')
                ->orWhere('roles.organization_id', $organizationId))
            ->pluck('model_has_roles.role_id')
            ->map(fn ($id) => (int) $id);
    }

    /**
     * Why the editor may not replace the target's roles with these (target null for a user being created), if not allowed.
     *
     * @param  Collection<int, int>  $roleIds
     */
    public function roleSyncDenial(User $editor, ?User $target, ?int $organizationId, Collection $roleIds): ?string
    {
        if ($editor->isSuperAdmin()) {
            return null;
        }

        $current = $target ? $this->assignedRoleIds($target) : collect();
        $changed = $roleIds->diff($current)->merge($current->diff($roleIds));

        if ($changed->isEmpty()) {
            return null;
        }

        if ($target !== null && $editor->is($target)) {
            return 'You cannot change your own roles.';
        }

        return $changed->diff($this->manageableRoles($editor, $organizationId)->modelKeys())->isEmpty()
            ? null
            : 'You cannot grant or revoke these roles.';
    }

    /**
     * Members of the organization who hold the permission, resolved independently of the ambient team.
     *
     * @return Collection<int, User>
     */
    public function organizationMembersWithPermission(int $organizationId, string $permission): Collection
    {
        return User::query()
            ->where('organization_id', $organizationId)
            ->get()
            ->filter(fn (User $user) => $user->hasOrganizationPermission($permission))
            ->values();
    }

    /**
     * Replace the target's roles, tying each organization role to its organization.
     *
     * @param  Collection<int, int>  $roleIds
     *
     * @throws ValidationException
     */
    public function syncRolesAs(User $editor, User $target, Collection $roleIds): void
    {
        if ($denial = $this->roleSyncDenial($editor, $target, $target->organization_id, $roleIds)) {
            throw ValidationException::withMessages(['roles' => $denial]);
        }

        $current = $this->assignedRoleIds($target);
        $removed = $current->diff($roleIds);
        $added = Role::whereKey($roleIds->diff($current))->get();

        DB::transaction(function () use ($target, $removed, $added): void {
            DB::table('model_has_roles')
                ->where('model_type', $target->getMorphClass())
                ->where('model_id', $target->id)
                ->whereIn('role_id', $removed)
                ->delete();

            DB::table('model_has_roles')->insert($added->map(fn (Role $role) => [
                'role_id' => $role->id,
                'model_type' => $target->getMorphClass(),
                'model_id' => $target->id,
                'organization_id' => $role->organization_id,
            ])->all());
        });

        $this->forgetRoles($target);
    }

    /**
     * Validation rule: the role exists and the caller may grant it to a member of the organization.
     */
    public function assignableRoleRule(User $caller, ?int $organizationId, string $column): Exists
    {
        return Rule::exists('roles', $column)
            ->where(fn (QueryBuilder $query) => $this->scopeToAssignableRoles($query, $caller, $organizationId));
    }

    /**
     * Validation rule: the role is global or belongs to the organization; a super admin without a target organization is unscoped.
     */
    public function organizationRoleRule(User $caller, ?int $organizationId, string $column): Exists
    {
        $rule = Rule::exists('roles', $column);

        if ($caller->isSuperAdmin() && $organizationId === null) {
            return $rule;
        }

        return $rule->where(fn (QueryBuilder $query) => $query
            ->whereNull('organization_id')
            ->orWhere('organization_id', $organizationId));
    }

    /**
     * The roles with these names; a role of the organization wins over a global one with the same name.
     *
     * @param  list<string>  $names
     * @return EloquentCollection<int, Role>
     */
    public function assignableRolesByName(User $caller, ?int $organizationId, array $names): EloquentCollection
    {
        $roles = Role::query()
            ->whereIn('name', $names)
            ->where(fn (Builder $query) => $this->scopeToAssignableRoles($query, $caller, $organizationId))
            ->get();
        $ownNames = $organizationId === null ? [] : $roles->whereNotNull('organization_id')->pluck('name')->all();

        return $roles->reject(fn (Role $role): bool => $role->getAttribute('organization_id') === null && in_array($role->name, $ownNames, true))->values();
    }

    /**
     * The role with this name (case-insensitive) that the caller may grant to a member of the organization, if any.
     */
    public function findAssignableRole(User $caller, ?int $organizationId, string $name): ?Role
    {
        return Role::query()
            ->whereRaw('LOWER(name) = LOWER(?)', [$name])
            ->where(fn (Builder $query) => $this->scopeToAssignableRoles($query, $caller, $organizationId))
            ->orderByRaw('CASE WHEN name = ? THEN 0 ELSE 1 END', [$name])
            ->orderByRaw('CASE WHEN organization_id IS NULL THEN 1 ELSE 0 END')
            ->first();
    }

    /**
     * Every role with this name that the caller may take from a member of the organization; other spellings count only when no name matches exactly.
     *
     * @return EloquentCollection<int, Role>
     */
    public function revocableRolesNamed(User $caller, ?int $organizationId, string $name): EloquentCollection
    {
        $roles = Role::query()
            ->whereRaw('LOWER(name) = LOWER(?)', [$name])
            ->where(fn (Builder $query) => $this->scopeToAssignableRoles($query, $caller, $organizationId))
            ->get();
        $exact = $roles->where('name', $name);

        return $exact->isEmpty() ? $roles : $exact;
    }

    public function canGrantRoleNamed(User $caller, ?int $organizationId, string $name): bool
    {
        return $this->grantableRole($caller, $organizationId, $name) !== null;
    }

    /**
     * The role with this name that the caller may grant to a new member of the organization, if any.
     */
    public function grantableRole(User $caller, ?int $organizationId, string $name): ?Role
    {
        $role = $this->findAssignableRole($caller, $organizationId, $name);

        return $role !== null && $this->roleChangeDenial($caller, null, new EloquentCollection([$role])) === null
            ? $role
            : null;
    }

    /**
     * Why the caller may not grant or revoke these roles for the target (null for a user being created), if not allowed.
     *
     * @param  EloquentCollection<int, Role>  $roles
     */
    public function roleChangeDenial(User $caller, ?User $target, EloquentCollection $roles): ?string
    {
        if ($caller->isSuperAdmin()) {
            return null;
        }

        if ($target !== null && $caller->is($target)) {
            return 'You cannot change your own roles.';
        }

        if ($this->crossesOrganization($caller, $target, $roles)) {
            return 'You cannot grant or revoke roles outside your organization.';
        }

        $rolePermissions = $roles->load('permissions')->flatMap(fn (Role $role) => $role->permissions->pluck('name'));

        return $this->exceedsPermissionsOf($caller, $rolePermissions)
            ? 'You cannot grant or revoke a role with permissions you do not have.'
            : null;
    }

    /**
     * @param  EloquentCollection<int, Role>  $roles
     */
    private function crossesOrganization(User $caller, ?User $target, EloquentCollection $roles): bool
    {
        if ($caller->organization_id === null) {
            return true;
        }

        if ($target !== null && $target->organization_id !== $caller->organization_id) {
            return true;
        }

        return $roles->contains(fn (Role $role) => $role->organization_id !== null && $role->organization_id !== $caller->organization_id);
    }

    /**
     * Whether the target user, or the given permission names, carry anything the caller lacks. A super admin target exceeds every other caller.
     *
     * @param  User|Collection<int, string>  $target
     */
    public function exceedsPermissionsOf(User $caller, User|Collection $target): bool
    {
        if ($caller->isSuperAdmin()) {
            return false;
        }

        if ($target instanceof User && $target->isSuperAdmin()) {
            return true;
        }

        $permissionNames = $target instanceof User ? $this->effectivePermissionNames($target) : $target;

        return $permissionNames->diff($this->effectivePermissionNames($caller))->isNotEmpty();
    }

    /**
     * Permission names granted through Spatie roles in the user's organization, global grants, direct permissions and active custom roles.
     *
     * @return Collection<int, string>
     */
    public function effectivePermissionNames(User $user): Collection
    {
        return $user->organizationPermissionNames();
    }

    private function forgetRoles(User $user): void
    {
        app(PermissionRegistrar::class)->forgetCachedPermissions();
        $user->unsetRelation('roles');
        $this->caches->invalidateOrganizationCaches($user->organization_id);
    }

    private function scopeToAssignableRoles(Builder|QueryBuilder $query, User $caller, ?int $organizationId): void
    {
        $query->where(fn ($organizationRoles) => $organizationRoles
            ->whereNotNull('organization_id')
            ->where('organization_id', $organizationId));

        if ($caller->isSuperAdmin()) {
            $query->orWhereNull('organization_id');
        }
    }

    /**
     * Assign role to user
     */
    public function assignRole(User $user, string $roleId): bool
    {
        $role = Role::findOrFail($roleId);

        if ($this->assignedRoleIds($user)->contains($role->id)) {
            return false;
        }

        DB::table('model_has_roles')->insert([
            'role_id' => $role->id,
            'model_type' => $user->getMorphClass(),
            'model_id' => $user->id,
            'organization_id' => $role->organization_id,
        ]);

        $this->forgetRoles($user);

        return true;
    }

    /**
     * Remove role from user
     */
    public function removeRole(User $user, string $roleId): bool
    {
        $removed = DB::table('model_has_roles')
            ->where('model_type', $user->getMorphClass())
            ->where('model_id', $user->id)
            ->where('role_id', Role::findOrFail($roleId)->id)
            ->delete();

        $this->forgetRoles($user);

        return $removed > 0;
    }

    /**
     * Remove every grant that does not belong to the user's organization, except global roles.
     */
    public function removeGrantsOfOtherOrganizations(User $user): void
    {
        DB::table('model_has_roles')
            ->where('model_type', $user->getMorphClass())
            ->where('model_id', $user->id)
            ->where(fn (QueryBuilder $grants) => $grants
                ->where('organization_id', '!=', $user->organization_id)
                ->orWhereIn('role_id', Role::query()->where('organization_id', '!=', $user->organization_id)->select('id')))
            ->delete();

        DB::table('model_has_permissions')
            ->where('model_type', $user->getMorphClass())
            ->where('model_id', $user->id)
            ->where(fn (QueryBuilder $grants) => $grants->whereNull('organization_id')->orWhere('organization_id', '!=', $user->organization_id))
            ->whereNotIn('permission_id', Permission::query()->whereNotNull('organization_id')->where('organization_id', $user->organization_id)->select('id'))
            ->delete();

        $user->customRoles()->detach(CustomRole::withTrashed()->where('organization_id', '!=', $user->organization_id)->pluck('id')->all());
        $user->unsetRelation('customRoles')->unsetRelation('permissions');

        $this->forgetRoles($user);
    }

    /**
     * Format user roles response
     */
    public function formatUserRolesResponse(Collection $roles): array
    {
        return $roles->map(function ($role) {
            return [
                'id' => $role->id,
                'name' => $role->name,
                'display_name' => $role->display_name ?? ucfirst($role->name),
                'permissions' => $role->permissions->pluck('name'),
            ];
        })->toArray();
    }
}
