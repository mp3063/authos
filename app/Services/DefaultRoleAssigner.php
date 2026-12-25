<?php

namespace App\Services;

use App\Models\Role;
use App\Models\User;

class DefaultRoleAssigner
{
    public const string ROLE_NAME = 'User';

    public function __construct(private readonly UserRoleService $roles) {}

    public function assign(User $user): void
    {
        $defaultRoles = Role::query()
            ->whereRaw('LOWER(name) = LOWER(?)', [self::ROLE_NAME]);

        $role = (clone $defaultRoles)->where('organization_id', $user->organization_id)->first()
            ?? (clone $defaultRoles)->whereNull('organization_id')->first();

        if ($role) {
            $this->roles->assignRole($user, (string) $role->id);
        }
    }
}
