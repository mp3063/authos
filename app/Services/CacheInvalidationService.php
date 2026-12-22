<?php

namespace App\Services;

use App\Models\User;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

class CacheInvalidationService
{
    private const string EVERY_ORGANIZATION = 'all';

    private const string SHARED = 'shared';

    /**
     * The version of the data this user can see; a cached answer of another version is out of date.
     */
    public function versionFor(?User $user): string
    {
        $scope = $user?->isSuperAdmin() ? self::EVERY_ORGANIZATION : (int) $user?->organization_id;

        return $scope.':'.self::version($scope).':'.self::version(self::SHARED);
    }

    /**
     * A role or permission without an organization is used by all of them.
     */
    public function invalidateDefinitionCaches(?int $organizationId): void
    {
        if ($organizationId !== null) {
            $this->invalidateOrganizationCaches($organizationId);

            return;
        }

        DB::afterCommit(fn (): bool => Cache::forget(self::versionKey(self::SHARED)));
    }

    /**
     * Drop every cached answer that shows data of the organization, once the change is committed.
     */
    public function invalidateOrganizationCaches(?int $organizationId): void
    {
        DB::afterCommit(function () use ($organizationId): void {
            Cache::forget(self::versionKey((int) $organizationId));
            Cache::forget(self::versionKey(self::EVERY_ORGANIZATION));
            Cache::forget("access_matrix_{$organizationId}");
        });
    }

    private static function version(int|string $scope): string
    {
        return Cache::rememberForever(self::versionKey($scope), fn (): string => Str::random(16));
    }

    private static function versionKey(int|string $scope): string
    {
        return "api_cache_version:{$scope}";
    }

    /**
     * Get cache statistics.
     */
    public function getCacheStats(): array
    {
        $store = Cache::getStore();
        $prefix = config('cache.prefix') ? config('cache.prefix').':' : '';

        if (method_exists($store, 'keys')) {
            $keys = $store->keys($prefix.'api_cache:*');
            $totalKeys = count($keys);

            // Sample some keys to estimate total size
            $sampleSize = min(100, $totalKeys);
            $sampleKeys = array_slice($keys, 0, $sampleSize);
            $sampleDataSize = 0;

            foreach ($sampleKeys as $key) {
                $value = $store->get($key);
                if ($value) {
                    $sampleDataSize += strlen(serialize($value));
                }
            }

            $estimatedTotalSize = $sampleSize > 0
                ? ($sampleDataSize / $sampleSize) * $totalKeys
                : 0;

            return [
                'total_keys' => $totalKeys,
                'estimated_size_bytes' => round($estimatedTotalSize),
                'estimated_size_mb' => round($estimatedTotalSize / 1024 / 1024, 2),
                'sample_size' => $sampleSize,
            ];
        }

        return [
            'total_keys' => 'unavailable',
            'estimated_size_bytes' => 'unavailable',
            'estimated_size_mb' => 'unavailable',
            'sample_size' => 0,
        ];
    }

    /**
     * Clear expired caches.
     */
    public function clearExpiredCaches(): int
    {
        // This is primarily handled by Redis automatically,
        // but we can implement custom logic if needed

        Log::info('Cache cleanup requested (handled by Redis TTL)');

        return 0; // Redis handles TTL automatically
    }
}
