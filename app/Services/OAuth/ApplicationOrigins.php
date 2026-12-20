<?php

namespace App\Services\OAuth;

use App\Models\Application;
use Illuminate\Support\Facades\Cache;

class ApplicationOrigins
{
    private const CACHE_KEY = 'cors:application-origins';

    /**
     * @return array<int, string>
     */
    public function all(): array
    {
        return Cache::rememberForever(self::CACHE_KEY, fn (): array => Application::query()
            ->where('is_active', true)
            ->pluck('allowed_origins')
            ->flatten()
            ->filter(fn (mixed $origin): bool => is_string($origin) && $origin !== '' && $origin !== '*')
            ->map(fn (string $origin): string => rtrim($origin, '/'))
            ->unique()
            ->values()
            ->all());
    }

    public function forget(): void
    {
        Cache::forget(self::CACHE_KEY);
    }
}
