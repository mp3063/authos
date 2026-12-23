<?php

namespace App\Http\Controllers\Api\Traits;

use Illuminate\Support\Facades\Cache;

trait CacheableResponse
{
    /**
     * Cache analytics data with custom duration
     */
    protected function cacheAnalytics(string $analyticsType, array $params, callable $callback, int $duration = 300): mixed
    {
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
}
