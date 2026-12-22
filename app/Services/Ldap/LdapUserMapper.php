<?php

namespace App\Services\Ldap;

use App\Models\Organization;
use App\Models\Role;
use App\Models\User;
use App\Services\CacheInvalidationService;
use Exception;
use Illuminate\Support\Facades\Log;
use Spatie\Permission\PermissionRegistrar;

class LdapUserMapper
{
    private const DEFAULT_ATTRIBUTE_MAPPING = [
        'mail' => 'email',
        'displayName' => 'name',
        'cn' => 'name_fallback',
        'givenName' => 'first_name',
        'sn' => 'last_name',
        'userPrincipalName' => 'email_fallback',
    ];

    /**
     * Map LDAP user to User model; null when the email belongs to a deleted user or a super admin
     *
     * @throws Exception
     */
    public function map(array $ldapUser, Organization $organization, ?array $attributeMapping = null, ?int $ldapConfigurationId = null): ?User
    {
        $mapping = $attributeMapping ?? self::DEFAULT_ATTRIBUTE_MAPPING;

        $email = $this->resolveMappedValue($ldapUser, $mapping, 'email', 'email_fallback');

        if (! $email) {
            throw new Exception('No email found in LDAP user data');
        }

        $email = User::normalizeEmail($email);

        $owner = User::withTrashed()->forEmail($email)->first();

        if ($owner !== null && ($owner->trashed() || $owner->isSuperAdmin())) {
            return null;
        }

        $name = $this->resolveMappedValue($ldapUser, $mapping, 'name', 'name_fallback');

        // Fallback: combine first_name + last_name
        if (! $name) {
            $firstName = $this->lastMappedValue($ldapUser, $mapping, 'first_name');
            $lastName = $this->lastMappedValue($ldapUser, $mapping, 'last_name');
            $name = trim("$firstName $lastName");
        }

        if (! $name) {
            $name = explode('@', $email)[0];
        }

        $user = User::firstOrNew(['email' => $email, 'organization_id' => $organization->id]);
        $user->name = $name;

        if (! $user->exists) {
            $user->password = bcrypt(bin2hex(random_bytes(16)));
            $user->email_verified_at = now();
            $user->ldap_configuration_id = $ldapConfigurationId;
        }

        $user->save();

        return $user;
    }

    /**
     * Assign application roles to a user based on their LDAP group memberships
     */
    public function assignRolesFromGroups(User $user, array $ldapUser, array $groupRoleMapping, string $groupAttribute = 'memberof'): void
    {
        if (empty($groupRoleMapping)) {
            return;
        }

        $userGroups = $ldapUser[strtolower($groupAttribute)] ?? [];
        if (isset($userGroups['count'])) {
            unset($userGroups['count']);
        }

        $registrar = app(PermissionRegistrar::class);
        $previousTeamId = $registrar->getPermissionsTeamId();

        try {
            $registrar->setPermissionsTeamId($user->organization_id);
            $user->setPermissionsTeamId($user->organization_id);

            foreach ($groupRoleMapping as $ldapGroupDn => $roleName) {
                if (! in_array($ldapGroupDn, $userGroups, true)) {
                    continue;
                }

                $role = $user->organization_id === null ? null : Role::where('name', $roleName)
                    ->where('organization_id', $user->organization_id)
                    ->first();

                if (! $role) {
                    Log::warning('LDAP group mapping names a role outside the organization', ['role' => $roleName, 'user_id' => $user->id]);

                    continue;
                }

                $user->assignRole($role);
            }
        } finally {
            $registrar->setPermissionsTeamId($previousTeamId);
            $user->setPermissionsTeamId($previousTeamId);
            $user->unsetRelation('roles');
            app(CacheInvalidationService::class)->invalidateOrganizationCaches($user->organization_id);
        }
    }

    /**
     * First value mapped to the primary field, otherwise the last value mapped to the fallback field.
     */
    private function resolveMappedValue(array $ldapUser, array $mapping, string $primaryField, string $fallbackField): mixed
    {
        $value = null;
        foreach ($mapping as $ldapAttr => $userField) {
            if (in_array($userField, [$primaryField, $fallbackField]) && ! empty($ldapUser[strtolower($ldapAttr)][0])) {
                $value = $ldapUser[strtolower($ldapAttr)][0];
                if ($userField === $primaryField) {
                    break;
                }
            }
        }

        return $value;
    }

    private function lastMappedValue(array $ldapUser, array $mapping, string $field): mixed
    {
        $value = '';
        foreach ($mapping as $ldapAttr => $userField) {
            if ($userField === $field && ! empty($ldapUser[strtolower($ldapAttr)][0])) {
                $value = $ldapUser[strtolower($ldapAttr)][0];
            }
        }

        return $value;
    }
}
