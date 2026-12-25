<?php

namespace App\Services;

use App\Models\CustomDomain;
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
        return collect([parse_url((string) config('app.url'), PHP_URL_HOST), ...(array) config('app.trusted_hosts'), ...$this->customDomains()])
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
        return rescue(fn (): array => Cache::remember(self::CACHE_KEY, self::CACHE_SECONDS, fn (): array => CustomDomain::query()->active()->pluck('domain')->all()), []);
    }
}
