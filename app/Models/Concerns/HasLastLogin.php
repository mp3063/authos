<?php

namespace App\Models\Concerns;

use Illuminate\Database\Eloquent\Builder;

/**
 * The last login is the latest successful sign-in in the authentication log
 */
trait HasLastLogin
{
    /**
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeWithLastLogin(Builder $query): Builder
    {
        return $query->withMax($this->successfulLogins(), 'created_at');
    }

    public function loadLastLogin(): static
    {
        return $this->loadMax($this->successfulLogins(), 'created_at');
    }

    /**
     * @return array<string, callable>
     */
    private function successfulLogins(): array
    {
        return ['authenticationLogs as last_login_at' => fn (Builder $logs) => $logs->whereIn('event', ['login_success', 'social_login_success', 'sso_login_success'])];
    }
}
