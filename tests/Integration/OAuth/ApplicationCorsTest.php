<?php

namespace Tests\Integration\OAuth;

use App\Models\Application;
use App\Models\Organization;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ApplicationCorsTest extends IntegrationTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config(['cors.allowed_origins' => ['https://console.example.com']]);
    }

    #[Test]
    public function it_allows_an_origin_listed_by_an_active_application(): void
    {
        $this->application(['https://spa.example.com']);

        $this->preflight('/oauth/token', 'https://spa.example.com')
            ->assertHeader('Access-Control-Allow-Origin', 'https://spa.example.com');
        $this->preflight('/.well-known/openid-configuration', 'https://spa.example.com')
            ->assertHeader('Access-Control-Allow-Origin', 'https://spa.example.com');
    }

    #[Test]
    public function it_still_allows_the_globally_configured_origin(): void
    {
        $this->application(['https://spa.example.com']);

        $this->preflight('/oauth/token', 'https://console.example.com')
            ->assertHeader('Access-Control-Allow-Origin', 'https://console.example.com');
    }

    #[Test]
    public function it_refuses_an_unlisted_origin(): void
    {
        $this->application(['https://spa.example.com']);

        $this->assertNotAllowed($this->preflight('/oauth/token', 'https://evil.example.com'), 'https://evil.example.com');
    }

    #[Test]
    public function it_drops_an_origin_when_the_application_is_deactivated(): void
    {
        $application = $this->application(['https://spa.example.com']);
        $this->preflight('/oauth/token', 'https://spa.example.com')->assertHeader('Access-Control-Allow-Origin', 'https://spa.example.com');

        $application->update(['is_active' => false]);

        $this->assertNotAllowed($this->preflight('/oauth/token', 'https://spa.example.com'), 'https://spa.example.com');
    }

    #[Test]
    public function it_stops_allowing_origins_of_a_deactivated_organization(): void
    {
        $application = $this->application(['https://spa.example.com']);
        $this->preflight('/oauth/token', 'https://spa.example.com')->assertHeader('Access-Control-Allow-Origin', 'https://spa.example.com');

        $application->organization->update(['is_active' => false]);

        $this->assertNotAllowed($this->preflight('/oauth/token', 'https://spa.example.com'), 'https://spa.example.com');
    }

    #[Test]
    public function it_allows_origins_again_after_an_organization_is_reactivated(): void
    {
        $application = $this->application(['https://spa.example.com']);
        $application->organization->update(['is_active' => false]);
        $this->assertNotAllowed($this->preflight('/oauth/token', 'https://spa.example.com'), 'https://spa.example.com');

        $application->organization->update(['is_active' => true]);

        $this->preflight('/oauth/token', 'https://spa.example.com')->assertHeader('Access-Control-Allow-Origin', 'https://spa.example.com');
    }

    #[Test]
    public function it_ignores_wildcard_and_malformed_application_origins(): void
    {
        $this->application(['https://*', '*.example.com', 'https://*.evil.example', 'https://spa.example.com/path', 'javascript:alert(1)']);

        foreach (['https://attacker.example', 'https://x.evil.example', 'https://spa.example.com'] as $origin) {
            $this->assertNotAllowed($this->preflight('/oauth/token', $origin), $origin);
        }
    }

    #[Test]
    public function it_applies_application_origins_only_to_oauth_endpoints(): void
    {
        $this->application(['https://spa.example.com']);

        $this->preflight('/api/v1/oauth/userinfo', 'https://spa.example.com')
            ->assertHeader('Access-Control-Allow-Origin', 'https://spa.example.com');
        $this->assertNotAllowed($this->preflight('/api/v1/users', 'https://spa.example.com'), 'https://spa.example.com');
        $this->assertNotAllowed($this->preflight('/admin/login', 'https://spa.example.com'), 'https://spa.example.com');
    }

    /**
     * @param  array<int, string>  $origins
     */
    private function application(array $origins): Application
    {
        return Application::factory()->create([
            'organization_id' => Organization::factory()->create()->id,
            'allowed_origins' => $origins,
        ]);
    }

    private function assertNotAllowed(TestResponse $response, string $origin): void
    {
        $this->assertNotSame($origin, $response->headers->get('Access-Control-Allow-Origin'));
    }

    private function preflight(string $uri, string $origin): TestResponse
    {
        return $this->call('OPTIONS', $uri, [], [], [], [
            'HTTP_ORIGIN' => $origin,
            'HTTP_ACCESS_CONTROL_REQUEST_METHOD' => 'POST',
        ]);
    }
}
