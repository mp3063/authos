<?php

namespace App\Services\BulkImport;

use App\Models\Role;
use App\Models\User;
use App\Services\UserRoleService;

class ImportRoles
{
    /** @var array<string, Role|null> */
    private array $grantable = [];

    public function __construct(
        private readonly ?User $creator,
        private readonly ?int $organizationId,
        private readonly UserRoleService $userRoles,
    ) {}

    /**
     * The role with this name that the creator of the import may give to a new user, if any.
     */
    public function grantable(string $name): ?Role
    {
        if ($this->creator === null) {
            return null;
        }

        if (! array_key_exists($name, $this->grantable)) {
            $this->grantable[$name] = $this->userRoles
                ->grantableRole($this->creator, $this->organizationId, $name, (new User)->getDefaultGuardName());
        }

        return $this->grantable[$name];
    }

    public static function denial(string $name): string
    {
        return "You cannot grant the role '{$name}'";
    }
}
