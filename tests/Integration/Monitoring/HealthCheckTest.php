<?php

namespace Tests\Integration\Monitoring;

use App\Models\User;
use App\Services\Monitoring\HealthCheckService;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Laravel\Passport\Passport;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

/**
 * Health Check Integration Tests
 *
 * Tests the health check endpoints used for monitoring system status,
 * Kubernetes probes, and service availability checks.
 *
 * Endpoints tested:
 * - GET /api/v1/health (basic liveness)
 * - GET /api/v1/health/detailed (comprehensive health)
 * - GET /api/v1/health/readiness (K8s readiness probe)
 * - GET /api/v1/health/liveness (K8s liveness probe)
 * - GET /api/v1/health/{component} (component-specific health)
 */
class HealthCheckTest extends IntegrationTestCase
{
    protected User $user;

    protected function setUp(): void
    {
        parent::setUp();

        $this->user = $this->createApiSuperAdmin();
    }

    protected function tearDown(): void
    {
        Passport::$keyPath = null;

        parent::tearDown();
    }

    private function failDatabaseHealthQuery(): void
    {
        DB::beforeExecuting(function (string $query) {
            if (str_contains($query, 'from "users" limit 1')) {
                throw new \RuntimeException('SQLSTATE secret-host-detail');
            }
        });
    }

    #[Test]
    public function oauth_failure_does_not_reveal_the_key_path(): void
    {
        $dir = storage_path('framework/testing/unreadable-oauth-keys');
        $privateKey = $dir.'/oauth-private.key';
        $this->actingAsApiUserWithToken($this->user);
        @mkdir($dir, 0777, true);
        copy(Passport::keyPath('oauth-public.key'), $dir.'/oauth-public.key');
        file_put_contents($privateKey, 'secret');
        chmod($privateKey, 0000);

        try {
            Passport::loadKeysFrom($dir);
            config(['passport.private_key' => null, 'passport.public_key' => null]);

            $response = $this->getJson('/api/health/oauth');
        } finally {
            chmod($privateKey, 0600);
            unlink($privateKey);
            unlink($dir.'/oauth-public.key');
            rmdir($dir);
        }

        $response->assertJsonPath('result.message', 'OAuth check failed');
        $response->assertJsonMissingPath('result.error');
        $this->assertStringNotContainsString($dir, $response->getContent());
    }

    #[Test]
    public function database_failure_message_is_generic(): void
    {
        $this->failDatabaseHealthQuery();

        $health = app(HealthCheckService::class)->checkDatabase();

        $this->assertSame('unhealthy', $health['status']);
        $this->assertSame('Database check failed', $health['message']);
        $this->assertArrayNotHasKey('error', $health);
        $this->assertStringNotContainsString('secret-host-detail', json_encode($health));
    }

    #[Test]
    public function the_failure_is_logged_to_the_monitoring_channel(): void
    {
        $this->failDatabaseHealthQuery();
        $channel = \Mockery::mock();
        $channel->shouldReceive('error')
            ->once()
            ->with('Database health check failed', \Mockery::on(
                fn (array $context) => isset($context['exception'], $context['error']) && $context['error'] !== ''
            ));
        Log::shouldReceive('channel')->with('monitoring')->andReturn($channel);

        $health = app(HealthCheckService::class)->checkDatabase();

        $this->assertSame('unhealthy', $health['status']);
    }

    #[Test]
    public function oauth_health_reads_keys_from_the_passport_key_path(): void
    {
        Passport::loadKeysFrom(storage_path('framework/testing/no-oauth-keys'));
        config(['passport.private_key' => null, 'passport.public_key' => null]);

        $health = app(HealthCheckService::class)->checkOAuth();

        $this->assertSame('degraded', $health['status']);
        $this->assertSame(['Private key not found', 'Public key not found'], $health['issues']);
    }

    #[Test]
    public function oauth_health_accepts_keys_from_the_environment(): void
    {
        Passport::loadKeysFrom(storage_path('framework/testing/no-oauth-keys'));
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $privatePem);
        config([
            'passport.private_key' => str_replace("\n", '\\n', $privatePem),
            'passport.public_key' => str_replace("\n", '\\n', openssl_pkey_get_details($key)['key']),
        ]);

        $health = app(HealthCheckService::class)->checkOAuth();

        $this->assertSame('healthy', $health['status']);
    }

    #[Test]
    public function basic_health_check_returns_ok_status(): void
    {
        // ARRANGE: System is running normally

        // ACT: Request basic health check
        $response = $this->getJson('/api/health');

        // ASSERT: Response indicates system is healthy
        $response->assertOk();
        $response->assertJsonStructure([
            'status',
            'timestamp',
        ]);

        $data = $response->json();
        $this->assertEquals('ok', $data['status']);
        $this->assertNotEmpty($data['timestamp']);
    }

    #[Test]
    public function detailed_health_check_includes_all_components(): void
    {
        // ARRANGE: Authenticated user with monitoring access (using Passport token)
        $this->actingAsApiUserWithToken($this->user);

        // ACT: Request detailed health check
        $response = $this->getJson('/api/v1/monitoring/health');

        // ASSERT: Response includes all service checks
        $response->assertOk();
        $response->assertJsonStructure([
            'status',
            'timestamp',
            'services' => [
                'database',
                'cache',
                'redis',
            ],
            'checks' => [
                'database',
                'cache',
            ],
            'version',
            'environment',
        ]);

        $data = $response->json();
        $this->assertContains($data['status'], ['ok', 'healthy', 'degraded']);
        $this->assertNotEmpty($data['version']);
        $this->assertNotEmpty($data['environment']);

        // Verify service statuses
        foreach ($data['services'] as $service => $status) {
            $this->assertContains(
                $status,
                ['ok', 'healthy', 'degraded', 'unhealthy', 'not_configured'],
                "Service {$service} has invalid status: {$status}"
            );
        }
    }

    #[Test]
    public function readiness_check_verifies_critical_services(): void
    {
        // ARRANGE: Authenticated user
        $this->actingAs($this->user);

        // ACT: Request readiness check (K8s probe)
        $response = $this->getJson('/api/health/readiness');

        // ASSERT: Readiness probe returns ready status
        $response->assertOk();
        $response->assertJsonStructure([
            'ready',
            'timestamp',
            'checks',
        ]);

        $data = $response->json();
        $this->assertTrue($data['ready'], 'System should be ready');
        $this->assertIsArray($data['checks']);
        $this->assertNotEmpty($data['timestamp']);

        // Verify critical services are checked
        $this->assertArrayHasKey('database', $data['checks']);
    }

    #[Test]
    public function liveness_check_confirms_application_running(): void
    {
        // ARRANGE: Authenticated user
        $this->actingAs($this->user);

        // ACT: Request liveness check (K8s probe)
        $response = $this->getJson('/api/health/liveness');

        // ASSERT: Liveness probe confirms app is alive
        $response->assertOk();
        $response->assertJsonStructure([
            'alive',
            'timestamp',
        ]);

        $data = $response->json();
        $this->assertTrue($data['alive']);
        $this->assertNotEmpty($data['timestamp']);
    }

    #[Test]
    public function database_component_health_check_succeeds(): void
    {
        // ARRANGE: Authenticated user, database is operational
        $this->actingAs($this->user);

        // Verify database is accessible
        $this->assertTrue(DB::connection()->getDatabaseName() !== null);

        $this->actingAsApiUserWithToken($this->user);

        // ACT: Check database component health
        $response = $this->getJson('/api/health/database');

        // ASSERT: Database health check passes
        $response->assertOk();
        $response->assertJsonStructure([
            'component',
            'result' => [
                'status',
            ],
            'timestamp',
        ]);

        $data = $response->json();
        $this->assertEquals('database', $data['component']);
        $this->assertContains(
            $data['result']['status'],
            ['healthy', 'ok']
        );
    }

    #[Test]
    public function cache_component_health_check_succeeds(): void
    {
        // ARRANGE: Authenticated user, cache is operational
        $this->actingAs($this->user);

        // Verify cache is working
        Cache::put('health_check_test', 'ok', 10);
        $this->assertEquals('ok', Cache::get('health_check_test'));

        $this->actingAsApiUserWithToken($this->user);

        // ACT: Check cache component health
        $response = $this->getJson('/api/health/cache');

        // ASSERT: Cache health check passes
        $response->assertOk();
        $response->assertJsonStructure([
            'component',
            'result' => [
                'status',
            ],
            'timestamp',
        ]);

        $data = $response->json();
        $this->assertEquals('cache', $data['component']);
        $this->assertContains(
            $data['result']['status'],
            ['healthy', 'ok']
        );

        // Cleanup
        Cache::forget('health_check_test');
    }

    #[Test]
    public function invalid_component_returns_error(): void
    {
        // ARRANGE: Authenticated user
        $this->actingAsApiUserWithToken($this->user);

        // ACT: Request health check for invalid component
        $response = $this->getJson('/api/health/invalid_component');

        // ASSERT: Returns 404 with valid components list
        $response->assertNotFound();
        $response->assertJsonStructure([
            'error',
            'valid_components',
        ]);

        $data = $response->json();
        $this->assertIsArray($data['valid_components']);
        $this->assertNotEmpty($data['valid_components']);
    }

    #[Test]
    public function it_requires_a_super_admin_for_detailed_health(): void
    {
        $this->getJson('/api/health/detailed')->assertUnauthorized();
        $this->getJson('/api/health/database')->assertUnauthorized();

        $this->actingAsApiUserWithToken($this->createApiUser());
        $this->getJson('/api/health/detailed')->assertForbidden();
        $this->getJson('/api/health/database')->assertForbidden();

        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        $this->getJson('/api/health/detailed')->assertSuccessful();
        $this->getJson('/api/health/database')->assertSuccessful();
    }

    #[Test]
    public function it_requires_authentication_for_sso_cleanup(): void
    {
        $this->postJson('/api/v1/sso/cleanup')->assertUnauthorized();

        $this->actingAsApiUserWithToken($this->createApiUser());
        $this->postJson('/api/v1/sso/cleanup')->assertForbidden();

        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        $this->postJson('/api/v1/sso/cleanup')->assertSuccessful();
    }
}
