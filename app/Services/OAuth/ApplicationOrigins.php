<?php

namespace App\Services\OAuth;

use App\Models\Application;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Cache;

class ApplicationOrigins
{
    private const CACHE_KEY = 'cors:active-application-origins';

    /**
     * @return array<int, string>
     */
    public function all(): array
    {
        return Cache::rememberForever(self::CACHE_KEY, fn (): array => Application::query()
            ->where('is_active', true)
            ->whereHas('organization', fn (Builder $query) => $query->where('is_active', true))
            ->pluck('allowed_origins')
            ->flatten()
            ->map(fn (mixed $origin): ?string => is_string($origin) ? self::strictOrigin($origin) : null)
            ->filter()
            ->unique()
            ->values()
            ->all());
    }

    public function forget(): void
    {
        Cache::forget(self::CACHE_KEY);
    }

    public static function strictOrigin(string $origin): ?string
    {
        $origin = rtrim(trim($origin), '/');

        if ($origin === '' || str_contains($origin, '*')) {
            return null;
        }

        $parts = parse_url($origin);

        if (
            ! is_array($parts)
            || ! in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true)
            || ($parts['host'] ?? '') === ''
            || array_diff(array_keys($parts), ['scheme', 'host', 'port']) !== []
        ) {
            return null;
        }

        return strtolower($parts['scheme']).'://'.strtolower($parts['host']).(isset($parts['port']) ? ':'.$parts['port'] : '');
    }
}
