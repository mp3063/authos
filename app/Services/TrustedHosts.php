<?php

namespace App\Services;

use App\Models\CustomDomain;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Cache;

class TrustedHosts
{
    private const string CACHE_KEY = 'trusted-hosts:custom-domains';

    private const int CACHE_SECONDS = 300;

    /**
     * @return list<string>
     */
    public function patterns(): array
    {
        $appUrl = (string) config('app.url');
        $appHost = parse_url($appUrl, PHP_URL_HOST) ?: parse_url('//'.$appUrl, PHP_URL_HOST);

        return collect([$appHost, ...(array) config('app.trusted_hosts'), ...$this->customDomains()])
            ->filter()
            ->map(fn (string $host): string => '^'.preg_quote($host).'$')
            ->values()
            ->all();
    }

    public function forget(): void
    {
        Cache::forget(self::CACHE_KEY);
    }

    /**
     * @return array<int, string>
     */
    private function customDomains(): array
    {
        return rescue(fn (): array => Cache::remember(self::CACHE_KEY, self::CACHE_SECONDS, fn (): array => CustomDomain::query()->active()
            ->whereHas('organization', fn (Builder $organization) => $organization->where('is_active', true))
            ->pluck('domain')
            ->all()), []);
    }
}
