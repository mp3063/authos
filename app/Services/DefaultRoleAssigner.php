<?php

namespace App\Services;

use App\Models\Role;
use App\Models\User;

class DefaultRoleAssigner
{
    public function __construct(private readonly UserRoleService $roles) {}

    public function assign(User $user): void
    {
        $defaultRoles = Role::query()
            ->where('guard_name', 'api')
            ->whereRaw('LOWER(name) = ?', ['user']);

        $role = (clone $defaultRoles)->where('organization_id', $user->organization_id)->first()
            ?? (clone $defaultRoles)->whereNull('organization_id')->first();

        if ($role) {
            $this->roles->assignRole($user, (string) $role->id);
        }
    }
}
