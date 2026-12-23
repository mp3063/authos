<?php

namespace App\Http\Controllers\Api\Traits;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Request;

trait CacheableResponse
{
    /**
     * Cache durations for different types of data (in seconds)
     */
    protected array $cacheDurations = [
        'user_permissions' => 600,     // 10 minutes
        'organization_settings' => 1800, // 30 minutes
        'application_config' => 3600,  // 1 hour
        'analytics_data' => 300,       // 5 minutes
        'user_data' => 300,           // 5 minutes
        'organization_data' => 600,   // 10 minutes
        'application_data' => 1800,   // 30 minutes
    ];

    /**
     * Generate a cache key for the current request
     */
    protected function generateCacheKey(string $prefix = '', array $params = []): string
    {
        $request = Request::instance();
        $baseKey = $prefix ?: $request->path();

        // Include query parameters in cache key
        $queryParams = $request->query();
        ksort($queryParams);

        // Include user context in cache key
        $user = auth('api')->user();
        $userContext = $user ? [
            'user_id' => $user->id,
            'org_id' => $user->organization_id,
        ] : [];

        // Combine all parameters
        $allParams = array_merge($queryParams, $params, $userContext);

        // Create unique cache key
        return 'api_cache:'.$baseKey.':'.md5(serialize($allParams));
    }

    /**
     * Cache a response with automatic key generation
     */
    protected function cacheResponse(string $type, callable $callback, array $params = []): mixed
    {
        $duration = $this->cacheDurations[$type] ?? 300;
        $cacheKey = $this->generateCacheKey($type, $params);

        return Cache::remember($cacheKey, $duration, fn () => $this->toCacheableData($callback()));
    }

    /**
     * Cache user-scoped data
     */
    protected function cacheUserData(int $userId, string $dataType, callable $callback): mixed
    {
        $duration = $this->cacheDurations['user_data'] ?? 300;
        $cacheKey = "user_data:{$userId}:{$dataType}:".md5(Request::instance()->getQueryString() ?? '');

        return Cache::remember($cacheKey, $duration, fn () => $this->toCacheableData($callback()));
    }

    /**
     * Cache analytics data with custom duration
     */
    protected function cacheAnalytics(string $analyticsType, array $params, callable $callback, ?int $duration = null): mixed
    {
        $duration = $duration ?? $this->cacheDurations['analytics_data'];
        $cacheKey = "analytics:{$analyticsType}:".md5(serialize($params));

        return Cache::remember($cacheKey, $duration, fn () => $this->toCacheableData($callback()));
    }

    /**
     * Convert a payload to plain arrays and scalars, the only values the cache unserializes
     */
    protected function toCacheableData(mixed $data): mixed
    {
        return json_decode(json_encode($data), true);
    }

    /**
     * Get cache statistics for monitoring
     */
    protected function getCacheStats(): array
    {
        return [
            'cache_enabled' => config('cache.default') !== 'array',
            'cache_driver' => config('cache.default'),
            'estimated_keys' => 'N/A', // Would need Redis/Memcached connection to get actual stats
            'hit_rate' => cache()->get('cache_hit_rate', 0),
        ];
    }
}
