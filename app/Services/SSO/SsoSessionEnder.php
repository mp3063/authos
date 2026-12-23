<?php

namespace App\Services\SSO;

use App\Models\SSOSession;
use App\Models\User;
use App\Services\CacheInvalidationService;
use Illuminate\Database\Eloquent\Builder;

class SsoSessionEnder
{
    public function __construct(private readonly CacheInvalidationService $caches) {}

    /**
     * An update of many rows fires no model events, so the cached answers are dropped here.
     *
     * @param  Builder<SSOSession>  $sessions
     * @param  array<string, mixed>  $attributes
     */
    public function end(Builder $sessions, array $attributes = []): int
    {
        $userIds = (clone $sessions)->distinct()->pluck('user_id');

        if ($userIds->isEmpty()) {
            return 0;
        }

        $ended = $sessions->update(['logged_out_at' => now(), ...$attributes]);

        User::withTrashed()->whereKey($userIds)->distinct()->pluck('organization_id')
            ->each(fn (?int $organizationId) => $this->caches->invalidateOrganizationCaches($organizationId));

        return $ended;
    }
}
