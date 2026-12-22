<?php

namespace App\Models\Concerns;

use Illuminate\Database\Eloquent\Builder;

/**
 * The last login is the latest sign-in to any application
 */
trait HasLastLogin
{
    /**
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeWithLastLogin(Builder $query): Builder
    {
        return $query->withMax('applications as last_login_at', 'user_applications.last_login_at');
    }

    public function loadLastLogin(): static
    {
        return $this->loadMax('applications as last_login_at', 'user_applications.last_login_at');
    }
}
