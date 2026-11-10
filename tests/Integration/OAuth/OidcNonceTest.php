<?php

namespace Tests\Integration\OAuth;

use App\Models\Application;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class OidcNonceTest extends IntegrationTestCase
{
    private string $redirectUri = 'https://app.example.com/callback';

    private Organization $organization;

    private User $user;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create();
        $this->user = User::factory()->create(['organization_id' => $this->organization->id]);
    }

    /**
     * @param  array<string, mixed>  $settings
     */
    private function createApp(array $settings = []): Application
    {
        $application = Application::factory()->create([
            'organization_id' => $this->organization->id,
            'redirect_uris' => [$this->redirectUri],
            'allowed_grant_types' => ['authorization_code', 'refresh_token'],
            'settings' => $settings,
        ]);

        $this->user->applications()->attach($application->id, ['granted_at' => now()]);

        return $application;
    }

    /**
     * @param  array<string, mixed>  $overrides
     */
    private function authorize(Application $application, array $overrides = []): TestResponse
    {
        $query = array_filter([
            'response_type' => 'code',
            'client_id' => $application->client_id,
            'redirect_uri' => $this->redirectUri,
            'scope' => 'openid',
            'state' => 'state-123',
            'code_challenge' => $this->generatePkceChallenge()['challenge'],
            'code_challenge_method' => 'S256',
            ...$overrides,
        ], fn (mixed $value): bool => $value !== null);

        return $this->actingAs($this->user, 'web')->get('/oauth/authorize?'.http_build_query($query));
    }

    private function approve(Application $application, TestResponse $consent): TestResponse
    {
        preg_match('/name="auth_token" value="([^"]+)"/', $consent->getContent(), $matches);

        return $this->actingAs($this->user, 'web')->post('/oauth/authorize', [
            'state' => 'state-123',
            'client_id' => $application->client_id,
            'auth_token' => $matches[1],
        ]);
    }

    private function nonceForClient(Application $application): ?string
    {
        return DB::table('oauth_auth_codes')->where('client_id', $application->client_id)->sole()->nonce;
    }

    /**
     * @return array<string, string>
     */
    private function redirectQuery(TestResponse $response): array
    {
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);

        return $query;
    }

    #[Test]
    public function it_stores_the_nonce_with_the_code_when_consent_is_auto_approved(): void
    {
        $application = $this->createApp(['auto_approve' => true]);
        $nonce = str_repeat('n', 255);

        $response = $this->authorize($application, ['nonce' => $nonce]);

        $response->assertRedirect();
        $this->assertNotEmpty($this->redirectQuery($response)['code'] ?? null);
        $this->assertSame($nonce, $this->nonceForClient($application));
        $this->assertNull(session('oidc.nonce'));
    }

    #[Test]
    public function it_stores_the_nonce_with_the_code_after_the_consent_screen(): void
    {
        $application = $this->createApp(['auto_approve' => false]);

        $consent = $this->authorize($application, ['nonce' => 'consent-nonce'])->assertOk();
        $this->assertDatabaseCount('oauth_auth_codes', 0);

        $response = $this->approve($application, $consent);

        $response->assertRedirect();
        $this->assertNotEmpty($this->redirectQuery($response)['code'] ?? null);
        $this->assertSame('consent-nonce', $this->nonceForClient($application));
        $this->assertNull(session('oidc.nonce'));
    }

    #[Test]
    public function it_does_not_carry_a_nonce_into_a_later_request_without_one(): void
    {
        $consentApp = $this->createApp(['auto_approve' => false]);
        $autoApp = $this->createApp(['auto_approve' => true]);

        $this->authorize($consentApp, ['nonce' => 'abandoned-nonce'])->assertOk();
        $this->approve($consentApp, $this->authorize($consentApp)->assertOk())->assertRedirect();

        $pendingConsent = $this->authorize($consentApp)->assertOk();
        $this->authorize($autoApp, ['nonce' => 'other-tab-nonce'])->assertRedirect();
        $this->approve($consentApp, $pendingConsent)->assertRedirect();

        $consentCodeNonces = DB::table('oauth_auth_codes')->where('client_id', $consentApp->client_id)->pluck('nonce');
        $this->assertSame([null, null], $consentCodeNonces->all());
        $this->assertSame('other-tab-nonce', $this->nonceForClient($autoApp));
    }

    #[Test]
    public function it_keeps_the_pending_consent_nonce_when_a_later_authorize_request_fails(): void
    {
        $application = $this->createApp(['auto_approve' => false]);
        $consent = $this->authorize($application, ['nonce' => 'nonce-a'])->assertOk();

        $failed = $this->authorize($application, ['nonce' => 'nonce-b', 'prompt' => 'none']);

        $failed->assertRedirect();
        $this->assertSame('consent_required', $this->redirectQuery($failed)['error'] ?? null);
        $this->approve($application, $consent)->assertRedirect();
        $this->assertSame('nonce-a', $this->nonceForClient($application));
    }

    #[Test]
    public function it_rejects_an_overlong_nonce(): void
    {
        $application = $this->createApp(['auto_approve' => false]);
        $this->authorize($application, ['nonce' => 'pending-nonce'])->assertOk();

        foreach ([str_repeat('n', 256), ['an', 'array']] as $nonce) {
            $response = $this->authorize($application, ['nonce' => $nonce]);

            $response->assertRedirect();
            $this->assertStringStartsWith($this->redirectUri.'?', (string) $response->headers->get('Location'));
            $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
            $this->assertSame([
                'error' => 'invalid_request',
                'error_description' => 'Invalid nonce',
                'state' => 'state-123',
            ], $this->redirectQuery($response));
        }

        $response = $this->authorize($application, ['nonce' => str_repeat('n', 256), 'redirect_uri' => 'https://evil.example.com/callback']);

        $response->assertStatus(400);
        $this->assertNull($response->headers->get('Location'));
        $this->assertDatabaseCount('oauth_auth_codes', 0);
        $this->assertSame('pending-nonce', session('oidc.nonce'));
    }
}
