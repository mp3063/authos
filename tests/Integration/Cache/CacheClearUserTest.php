<?php

namespace Tests\Integration\Cache;

use App\Models\Organization;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;
use Throwable;

class CacheClearUserTest extends IntegrationTestCase
{
    #[Test]
    public function it_clears_only_the_given_users_api_cache_entries(): void
    {
        config(['cache.default' => 'database']);
        $prefix = config('cache.prefix', '');
        $organization = Organization::factory()->create();
        $user = $this->createUser(['organization_id' => $organization->id], 'User', 'api');
        $other = $this->createUser(['organization_id' => $organization->id], 'User', 'api');
        $perms = md5('users.read');
        $query = md5('');

        $own = [
            "api_cache:GET:_api_v1_users:{$query}:{$user->id}:{$perms}",
            "api_cache:GET:_api_v1_organizations:{$query}:{$user->id}:".md5('a'),
        ];
        $others = [
            "api_cache:GET:_api_v1_users:{$query}:{$other->id}:{$perms}",
            "api_cache:GET:_api_v1_users_{$user->id}:{$query}:{$other->id}:{$perms}",
            "api_cache:GET:_api_v1_users:{$user->id}:{$other->id}:{$perms}",
            "api_cache:GET:_api_v1_users:{$query}:{$other->id}:{$user->id}",
        ];
        foreach ([...$own, ...$others] as $key) {
            DB::table('cache')->insert(['key' => $prefix.$key, 'value' => 's:1:"x";', 'expiration' => now()->addHour()->timestamp]);
        }

        $this->actingAsApiUserWithToken($user)->deleteJson('/api/v1/cache/clear-user')->assertOk();

        foreach ($own as $key) {
            $this->assertDatabaseMissing('cache', ['key' => $prefix.$key]);
        }
        foreach ($others as $key) {
            $this->assertDatabaseHas('cache', ['key' => $prefix.$key]);
        }
    }

    #[Test]
    public function it_deletes_the_entries_from_redis(): void
    {
        config(['cache.default' => 'redis', 'database.redis.cache.database' => '15', 'database.redis.options.prefix' => 'test-'.Str::random(12).'-']);
        $redis = Redis::connection('cache');
        try {
            $redis->ping();
        } catch (Throwable) {
            $this->markTestSkipped('Redis is not running.');
        }
        $organization = Organization::factory()->create();
        $user = $this->createUser(['organization_id' => $organization->id], 'User', 'api');
        $own = 'api_cache:GET:_api_v1_users:'.md5('').":{$user->id}:".md5('a');
        $other = 'api_cache:GET:_api_v1_users:'.md5('').':'.($user->id + 1).':'.md5('a');
        Cache::store('redis')->put($own, 'x', 60);
        Cache::store('redis')->put($other, 'x', 60);

        $this->actingAsApiUserWithToken($user)->deleteJson('/api/v1/cache/clear-user')->assertOk()->assertJsonPath('data.keys_cleared', 1);

        $this->assertNull(Cache::store('redis')->get($own));
        $this->assertSame('x', Cache::store('redis')->get($other));
        Cache::store('redis')->forget($other);
    }
}
