<?php

namespace App\Models;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Relations\HasOne;
use Laravel\Passport\Client;
use Laravel\Passport\Scope;

class OAuthClient extends Client
{
    public function application(): HasOne
    {
        return $this->hasOne(Application::class, 'passport_client_id');
    }

    /**
     * @param  Scope[]  $scopes
     */
    public function skipsAuthorization(Authenticatable $user, array $scopes): bool
    {
        return (bool) ($this->application?->settings['auto_approve'] ?? false);
    }
}
