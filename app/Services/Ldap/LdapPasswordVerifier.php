<?php

namespace App\Services\Ldap;

use App\Models\LdapConfiguration;
use App\Models\User;
use App\Services\LdapAuthService;
use Exception;

class LdapPasswordVerifier
{
    public function __construct(private LdapAuthService $ldap) {}

    public function verifies(User $user, string $password): bool
    {
        if ($user->ldap_configuration_id === null || $password === '' || $user->isSuperAdmin()) {
            return false;
        }

        $config = LdapConfiguration::query()
            ->whereKey($user->ldap_configuration_id)
            ->where('organization_id', $user->organization_id)
            ->where('is_active', true)
            ->first();

        if ($config === null) {
            return false;
        }

        try {
            return $this->ldap->authenticateUser($user->email, $password, $config, $this->emailAttribute($config))?->is($user) === true;
        } catch (Exception) {
            return false;
        }
    }

    private function emailAttribute(LdapConfiguration $config): string
    {
        $mapping = $config->sync_settings['attribute_mapping'] ?? ['mail' => 'email'];
        $attribute = array_search('email', $mapping, true);

        return is_string($attribute) ? $attribute : 'mail';
    }
}
