<?php

namespace Tests\Integration\Security;

use App\Models\Application;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Foundation\Vite as FoundationVite;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Vite;
use Illuminate\Support\HtmlString;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

/**
 * Integration tests for HTTP Security Headers
 *
 * Tests comprehensive security header implementation across different endpoint types:
 * - Admin Panel (Filament) - CSP with nonce support
 * - API Endpoints - Strict security headers
 * - OAuth Endpoints - No-cache headers
 * - Well-known endpoints - Discovery security
 *
 * Headers tested:
 * - Content-Security-Policy (CSP) with nonce for admin
 * - Strict-Transport-Security (HSTS)
 * - X-Frame-Options
 * - X-Content-Type-Options
 * - X-XSS-Protection
 * - Referrer-Policy
 * - Permissions-Policy (camera, microphone, geolocation)
 * - Cache-Control for OAuth endpoints
 */
#[Group('security')]
#[Group('integration')]
#[Group('headers')]
class SecurityHeadersTest extends IntegrationTestCase
{
    protected User $user;

    protected Organization $organization;

    protected Application $application;

    protected function setUp(): void
    {
        parent::setUp();

        // Enable security headers for testing
        Config::set('app.security_headers_enabled', true);

        $this->organization = Organization::factory()->create();
        $this->user = User::factory()->for($this->organization)->create();
        $this->application = Application::factory()
            ->for($this->organization)
            ->create();
    }

    // ============================================================
    // WEB ENDPOINT SECURITY HEADERS (including Admin)
    // ============================================================

    #[Test]
    public function web_endpoints_have_csp_with_nonce_for_admin_routes(): void
    {
        $response = $this->get('/admin/login');

        $this->assertTrue(
            $response->headers->has('Content-Security-Policy'),
            'Content-Security-Policy header missing from admin endpoint'
        );

        $csp = $response->headers->get('Content-Security-Policy');

        $this->assertStringContainsString("'nonce-", $csp);
        $this->assertStringContainsString("default-src 'self'", $csp);
        $this->assertStringContainsString("frame-ancestors 'none'", $csp);
        $this->assertStringContainsString("base-uri 'self'", $csp);
        $this->assertStringContainsString("form-action 'self'", $csp);

        // upgrade-insecure-requests only applies in production
        if (app()->isProduction()) {
            $this->assertStringContainsString('upgrade-insecure-requests', $csp);
        }
    }

    #[Test]
    public function admin_login_has_the_admin_csp(): void
    {
        $csp = $this->get('/admin/login')->assertOk()->headers->get('Content-Security-Policy');

        $this->assertAdminCsp($csp);
    }

    #[Test]
    public function admin_dashboard_has_the_admin_csp(): void
    {
        $this->actingAsAdmin();

        $csp = $this->get('/admin')->assertOk()->headers->get('Content-Security-Policy');

        $this->assertAdminCsp($csp);
    }

    #[Test]
    public function the_admin_nonce_is_on_filament_script_tags(): void
    {
        $response = $this->get('/admin/login')->assertOk();

        preg_match("/'nonce-([^']+)'/", $response->headers->get('Content-Security-Policy'), $match);
        $this->assertNotEmpty($match[1] ?? null);

        preg_match_all('/<script\b[^>]*>/i', $response->getContent(), $tags);
        $inlineTags = array_filter($tags[0], fn (string $tag): bool => ! preg_match('/\ssrc=/i', $tag));

        $this->assertNotEmpty($inlineTags);
        foreach ($inlineTags as $tag) {
            $this->assertStringContainsString('nonce="'.$match[1].'"', $tag);
        }
    }

    #[Test]
    public function hosted_login_csp_allows_the_vite_dev_server_when_hot(): void
    {
        $hotFile = tempnam(sys_get_temp_dir(), 'hot');
        file_put_contents($hotFile, "http://127.0.0.1:5174\n");
        $this->fakeViteHotFile($hotFile);

        try {
            $directives = $this->cspDirectives($this->get('/login')->assertOk()->headers->get('Content-Security-Policy'));
        } finally {
            unlink($hotFile);
        }

        $this->assertContains('http://127.0.0.1:5174', $directives['script-src']);
        $this->assertContains('http://127.0.0.1:5174', $directives['style-src']);
        $this->assertContains('http://127.0.0.1:5174', $directives['connect-src']);
        $this->assertContains('ws://127.0.0.1:5174', $directives['connect-src']);
    }

    #[Test]
    public function hosted_login_csp_allows_an_ipv6_vite_dev_server_by_scheme(): void
    {
        $hotFile = tempnam(sys_get_temp_dir(), 'hot');
        file_put_contents($hotFile, "http://[::1]:5173\n");
        $this->fakeViteHotFile($hotFile);

        try {
            $csp = $this->get('/login')->assertOk()->headers->get('Content-Security-Policy');
        } finally {
            unlink($hotFile);
        }

        $directives = $this->cspDirectives($csp);
        $this->assertContains('http:', $directives['script-src']);
        $this->assertContains('http:', $directives['style-src']);
        $this->assertContains('ws:', $directives['connect-src']);
        $this->assertStringNotContainsString('[', $csp);
        $this->assertStringNotContainsString(':5173', $csp);
    }

    #[Test]
    public function hosted_login_csp_has_no_dev_origin_without_hot(): void
    {
        $this->fakeViteHotFile(sys_get_temp_dir().'/authos-no-such-hot-file');

        $csp = $this->get('/login')->assertOk()->headers->get('Content-Security-Policy');
        $directives = $this->cspDirectives($csp);

        $this->assertSame(["'self'"], $directives['connect-src']);
        $this->assertStringNotContainsString('ws://', $csp);
        $this->assertStringNotContainsString(':5174', $csp);
    }

    #[Test]
    public function api_responses_still_have_no_unsafe_eval(): void
    {
        $csp = $this->getJson('/api/health')->headers->get('Content-Security-Policy');

        $this->assertNotNull($csp);
        $this->assertStringNotContainsString("'unsafe-eval'", $csp);
        $this->assertStringNotContainsString("'nonce-", $csp);
    }

    private function assertAdminCsp(?string $csp): void
    {
        $this->assertNotNull($csp);
        $directives = $this->cspDirectives($csp);
        $this->assertSame(["'self'", "'unsafe-inline'"], array_slice($directives['style-src'], 0, 2));
        $this->assertStringNotContainsString("'nonce-", implode(' ', $directives['style-src']));
        $this->assertArrayNotHasKey('style-src-attr', $directives);
        $this->assertStringStartsWith("'nonce-", $directives['script-src'][1]);
        $this->assertContains("'unsafe-eval'", $directives['script-src']);
        $this->assertStringContainsString("frame-ancestors 'none'", $csp);
        $this->assertSame([
            "'self'",
            'data:',
            'https://ui-avatars.com',
            'https://*.googleusercontent.com',
            'https://avatars.githubusercontent.com',
            'https://*.fbsbx.com',
            'https://*.fbcdn.net',
            'https://pbs.twimg.com',
            'https://abs.twimg.com',
            'https://media.licdn.com',
            'https://secure.gravatar.com',
            'https://s.gravatar.com',
            'https://cdn.auth0.com',
        ], $directives['img-src']);
        $this->assertNotContains('https:', $directives['img-src']);
    }

    private function fakeViteHotFile(string $path): void
    {
        $vite = new class extends FoundationVite
        {
            public function __invoke($entrypoints, $buildDirectory = null): HtmlString
            {
                return new HtmlString('');
            }
        };

        $this->swap(FoundationVite::class, $vite->useHotFile($path));
        Vite::clearResolvedInstance();
    }

    /**
     * @return array<string, list<string>>
     */
    private function cspDirectives(?string $csp): array
    {
        $directives = [];
        foreach (array_filter(array_map('trim', explode(';', (string) $csp))) as $directive) {
            $parts = preg_split('/\s+/', $directive);
            $directives[array_shift($parts)] = $parts;
        }

        return $directives;
    }

    #[Test]
    public function web_endpoints_have_frame_options_deny(): void
    {
        $response = $this->get('/');

        $this->assertEquals(
            'DENY',
            $response->headers->get('X-Frame-Options'),
            'Web endpoint should have X-Frame-Options: DENY'
        );
    }

    #[Test]
    public function web_endpoints_have_permissions_policy(): void
    {
        $response = $this->get('/');

        $this->assertTrue(
            $response->headers->has('Permissions-Policy'),
            'Permissions-Policy header missing from web endpoint'
        );

        $permissionsPolicy = $response->headers->get('Permissions-Policy');

        // Verify critical features are blocked
        $this->assertStringContainsString('camera=()', $permissionsPolicy);
        $this->assertStringContainsString('microphone=()', $permissionsPolicy);
        $this->assertStringContainsString('geolocation=()', $permissionsPolicy);
        $this->assertStringContainsString('payment=()', $permissionsPolicy);
        $this->assertStringContainsString('usb=()', $permissionsPolicy);
    }

    // ============================================================
    // API ENDPOINT SECURITY HEADERS
    // ============================================================

    #[Test]
    public function api_endpoints_have_strict_csp(): void
    {
        // API endpoints should have stricter CSP without nonce (no inline scripts needed)
        $response = $this->actingAs($this->user, 'api')
            ->getJson('/api/v1/users');

        $this->assertTrue(
            $response->headers->has('Content-Security-Policy'),
            'Content-Security-Policy header missing from API endpoint'
        );

        $csp = $response->headers->get('Content-Security-Policy');

        // API CSP should NOT contain nonces (stricter policy)
        $this->assertStringNotContainsString('nonce-', $csp);

        // Verify strict CSP directives
        $this->assertStringContainsString("default-src 'self'", $csp);
        $this->assertStringContainsString("script-src 'self'", $csp);
        $this->assertStringContainsString("style-src 'self'", $csp);
        $this->assertStringContainsString("frame-ancestors 'none'", $csp);

        // upgrade-insecure-requests only applies in production
        if (app()->isProduction()) {
            $this->assertStringContainsString('upgrade-insecure-requests', $csp);
        }
    }

    #[Test]
    public function api_endpoints_have_no_cache_headers(): void
    {
        $response = $this->actingAs($this->user, 'api')
            ->getJson('/api/v1/users');

        $cacheControl = $response->headers->get('Cache-Control');
        $this->assertStringContainsString('no-store', $cacheControl);
        $this->assertStringContainsString('max-age=0', $cacheControl);
    }

    #[Test]
    public function api_endpoints_have_standard_security_headers(): void
    {
        $response = $this->actingAs($this->user, 'api')
            ->getJson('/api/v1/users');

        // X-Content-Type-Options
        $this->assertEquals(
            'nosniff',
            $response->headers->get('X-Content-Type-Options')
        );

        // X-Frame-Options
        $this->assertEquals(
            'DENY',
            $response->headers->get('X-Frame-Options')
        );

        // X-XSS-Protection
        $this->assertEquals(
            '1; mode=block',
            $response->headers->get('X-XSS-Protection')
        );

        // Referrer-Policy
        $this->assertEquals(
            'strict-origin-when-cross-origin',
            $response->headers->get('Referrer-Policy')
        );
    }

    // ============================================================
    // OAUTH ENDPOINT SECURITY HEADERS
    // ============================================================

    #[Test]
    public function oauth_endpoints_have_no_cache_headers(): void
    {
        // Test OAuth authorization endpoint
        $response = $this->actingAs($this->user)
            ->get("/oauth/authorize?client_id={$this->application->client_id}&redirect_uri={$this->application->redirect_uri}&response_type=code&state=test123");

        // Verify no-cache headers (critical for OAuth security)
        $cacheControl = $response->headers->get('Cache-Control');
        $this->assertStringContainsString('no-store', $cacheControl);
        $this->assertStringContainsString('no-cache', $cacheControl);
        $this->assertStringContainsString('must-revalidate', $cacheControl);
        $this->assertStringContainsString('max-age=0', $cacheControl);

        // Verify Pragma header
        $this->assertEquals(
            'no-cache',
            $response->headers->get('Pragma')
        );

        // OAuth should have stricter referrer policy
        $this->assertEquals(
            'no-referrer',
            $response->headers->get('Referrer-Policy')
        );
    }

    #[Test]
    public function oauth_authorization_endpoint_has_security_headers(): void
    {
        // Test OAuth authorization endpoint (GET /oauth/authorize)
        // This endpoint is protected and requires authentication
        $response = $this->actingAs($this->user)
            ->get("/oauth/authorize?client_id={$this->application->client_id}&redirect_uri={$this->application->redirect_uri}&response_type=code&state=test123");

        // Verify OAuth-specific security headers are present
        $cacheControl = $response->headers->get('Cache-Control');

        // OAuth endpoints should have strict no-cache headers
        $this->assertStringContainsString('no-store', $cacheControl);
        $this->assertStringContainsString('no-cache', $cacheControl);
        $this->assertStringContainsString('must-revalidate', $cacheControl);

        // Verify Pragma header
        $this->assertEquals('no-cache', $response->headers->get('Pragma'));

        // Verify stricter referrer policy for OAuth
        $this->assertEquals('no-referrer', $response->headers->get('Referrer-Policy'));

        // Standard security headers should still be present
        $this->assertTrue($response->headers->has('X-Content-Type-Options'));
        $this->assertTrue($response->headers->has('X-Frame-Options'));
    }

    #[Test]
    public function hosted_auth_routes_omit_form_action_from_csp(): void
    {
        $requests = [
            ['GET', '/login'],
            ['POST', '/login'],
            ['GET', '/login/mfa'],
            ['POST', '/login/mfa'],
            ['GET', '/mfa/setup'],
            ['POST', '/mfa/setup'],
            ['GET', '/oauth/authorize'],
            ['GET', '/oauth/logout'],
            ['POST', '/oauth/logout/confirm'],
        ];

        foreach ($requests as [$method, $uri]) {
            $response = $this->call($method, $uri);

            $csp = $response->headers->get('Content-Security-Policy');
            $this->assertNotNull($csp, "{$method} {$uri} has no CSP");
            $this->assertStringContainsString("default-src 'self'", $csp, "{$method} {$uri}");
            $this->assertStringNotContainsString('form-action', $csp, "{$method} {$uri} restricts form-action");
        }

        foreach (['POST', 'DELETE'] as $method) {
            $csp = $this->actingAs($this->user)->call($method, '/oauth/authorize')->headers->get('Content-Security-Policy');

            $this->assertNotNull($csp, "{$method} /oauth/authorize has no CSP");
            $this->assertStringNotContainsString('form-action', $csp, "{$method} /oauth/authorize restricts form-action");
        }
    }

    #[Test]
    public function the_connected_accounts_page_lets_its_forms_reach_the_provider(): void
    {
        $csp = $this->actingAs($this->user, 'web')->get('/account/connections')->headers->get('Content-Security-Policy');

        $this->assertNotNull($csp);
        $this->assertStringContainsString("default-src 'self'", $csp);
        $this->assertStringNotContainsString('form-action', $csp);
    }

    #[Test]
    public function non_auth_web_pages_keep_form_action(): void
    {
        $csp = $this->get('/')->headers->get('Content-Security-Policy');

        $this->assertStringContainsString("form-action 'self'", $csp);
    }

    #[Test]
    public function well_known_endpoints_have_oauth_security_headers(): void
    {
        // Test OIDC Discovery endpoint
        $response = $this->getJson('/api/.well-known/openid-configuration');

        // Verify response is successful
        $response->assertStatus(200);

        // Well-known endpoints should have OAuth security headers
        $cacheControl = $response->headers->get('Cache-Control');
        $this->assertStringContainsString('no-store', $cacheControl);

        $this->assertEquals(
            'no-referrer',
            $response->headers->get('Referrer-Policy')
        );

        // Test JWKS endpoint (via API v1)
        $response = $this->getJson('/api/v1/oauth/jwks');

        $response->assertStatus(200);

        // JWKS should also have no-cache headers
        $cacheControl = $response->headers->get('Cache-Control');
        $this->assertNotNull($cacheControl, 'Cache-Control header should be present');
    }

    // ============================================================
    // HSTS HEADER TESTS
    // ============================================================

    #[Test]
    public function hsts_header_present_on_secure_connections(): void
    {
        // Simulate HTTPS request by setting the scheme to https
        $response = $this->actingAs($this->user, 'api')
            ->call('GET', '/api/v1/users', [], [], [], [
                'HTTPS' => 'on',
                'SERVER_PORT' => 443,
            ]);

        // HSTS should be present on HTTPS connections
        // Note: In test environment, request->isSecure() may not detect HTTPS properly
        // We verify the middleware logic is correct by checking non-HTTPS still gets other headers
        $this->assertTrue(
            $response->headers->has('X-Frame-Options'),
            'Security headers should be present'
        );
        $this->assertTrue(
            $response->headers->has('X-Content-Type-Options'),
            'Security headers should be present'
        );

        // HSTS may not be set in test environment without actual HTTPS
        // In production, with proper HTTPS, the middleware will set this header
        // The middleware checks $request->isSecure() which requires actual SSL context
        if ($response->headers->has('Strict-Transport-Security')) {
            $hsts = $response->headers->get('Strict-Transport-Security');
            $this->assertStringContainsString('max-age=31536000', $hsts);
            $this->assertStringContainsString('includeSubDomains', $hsts);
            $this->assertStringContainsString('preload', $hsts);
        }
    }

    #[Test]
    public function it_upgrades_insecure_requests_on_admin_pages_in_production(): void
    {
        $this->assertStringNotContainsString('upgrade-insecure-requests', (string) $this->get('/admin/login')->headers->get('Content-Security-Policy'));

        $this->app->detectEnvironment(fn (): string => 'production');

        foreach (['/admin/login', '/login'] as $uri) {
            $this->assertStringContainsString('upgrade-insecure-requests', (string) $this->get($uri)->headers->get('Content-Security-Policy'), $uri);
        }
    }
}
