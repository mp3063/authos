<?php

namespace Tests\Integration\Security;

use App\Models\CustomDomain;
use App\Models\Organization;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class TrustedProxiesAndHostsTest extends IntegrationTestCase
{
    private const array FORWARDED = ['X-Forwarded-For' => '198.51.100.7', 'X-Forwarded-Host' => 'evil.example', 'X-Forwarded-Proto' => 'https'];

    protected function setUp(): void
    {
        parent::setUp();

        config(['app.url' => 'https://auth.example.com']);
        Route::get('/address-probe', fn (Request $request): array => [$request->ip(), $request->getSchemeAndHttpHost()]);
    }

    protected function tearDown(): void
    {
        Request::setTrustedHosts([]);
        Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);

        parent::tearDown();
    }

    #[Test]
    public function without_a_configured_proxy_nobody_chooses_their_own_address(): void
    {
        $this->get('/address-probe', self::FORWARDED)->assertOk()->assertExactJson(['127.0.0.1', 'http://localhost']);
    }

    #[Test]
    #[TestWith(['127.0.0.1', true])]
    #[TestWith(['10.0.0.5, 127.0.0.0/8', true])]
    #[TestWith(['*', true])]
    #[TestWith(['10.0.0.5', false])]
    public function only_a_configured_proxy_speaks_for_the_visitor(string $proxies, bool $trusted): void
    {
        config(['trustedproxy.proxies' => $proxies]);

        $this->get('/address-probe', self::FORWARDED)
            ->assertExactJson($trusted ? ['198.51.100.7', 'https://evil.example'] : ['127.0.0.1', 'http://localhost']);
    }

    #[Test]
    #[TestWith(['auth.example.com', 200])]
    #[TestWith(['AUTH.example.com', 200])]
    #[TestWith(['internal.example.net', 200])]
    #[TestWith(['login.customer.example', 200])]
    #[TestWith(['evil.example', 400])]
    #[TestWith(['sub.auth.example.com', 400])]
    #[TestWith(['auth.example.com.evil.example', 400])]
    #[TestWith(['authXexample.com', 400])]
    #[TestWith(['pending.customer.example', 400])]
    #[TestWith(['switched-off.customer.example', 400])]
    #[TestWith(['login.closed.example', 400])]
    public function only_known_hosts_are_answered(string $host, int $status): void
    {
        config(['app.trusted_hosts' => ['internal.example.net']]);
        CustomDomain::factory()->verified()->create(['domain' => 'login.customer.example']);
        CustomDomain::factory()->create(['domain' => 'pending.customer.example']);
        CustomDomain::factory()->verified()->create(['domain' => 'switched-off.customer.example', 'is_active' => false]);
        CustomDomain::factory()->verified()->create(['domain' => 'login.closed.example', 'organization_id' => Organization::factory()->create(['is_active' => false])]);
        $this->app->detectEnvironment(fn (): string => 'production');

        $this->get("http://{$host}/address-probe")->assertStatus($status);
        $this->get("http://{$host}/api/v1/auth/user", ['Accept' => 'application/json'])->assertStatus($status === 200 ? 401 : 400);
    }

    #[Test]
    #[TestWith(['auth.example.com', 200])]
    #[TestWith(['evil.example', 400])]
    public function an_app_url_without_a_scheme_still_names_the_host(string $host, int $status): void
    {
        config(['app.url' => 'auth.example.com']);
        $this->app->detectEnvironment(fn (): string => 'production');

        $this->get("http://{$host}/address-probe")->assertStatus($status);
    }

    #[Test]
    public function a_forwarded_host_is_checked_as_well(): void
    {
        config(['trustedproxy.proxies' => '*']);
        $this->app->detectEnvironment(fn (): string => 'production');

        $this->get('http://auth.example.com/address-probe', self::FORWARDED)->assertStatus(400);
    }

    #[Test]
    public function a_domain_is_answered_as_soon_as_it_is_verified_and_no_longer_when_it_is_deleted(): void
    {
        $domain = CustomDomain::factory()->create(['domain' => 'login.customer.example']);
        $this->app->detectEnvironment(fn (): string => 'production');
        $answer = function (): TestResponse {
            Request::setTrustedHosts([]);

            return $this->get('http://login.customer.example/address-probe');
        };

        $answer()->assertStatus(400);
        $domain->update(['verified_at' => now(), 'is_active' => true]);
        $answer()->assertOk();
        $domain->delete();
        $answer()->assertStatus(400);
    }
}
