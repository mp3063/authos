<?php

namespace Tests\Integration\OAuth;

use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Passport;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class AuthorizeEnforcementTest extends IntegrationTestCase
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
    private function createApp(array $settings = [], array $attributes = []): Application
    {
        return Application::factory()->create([
            'organization_id' => $this->organization->id,
            'redirect_uris' => [$this->redirectUri],
            'allowed_grant_types' => ['authorization_code', 'refresh_token'],
            'settings' => $settings,
            ...$attributes,
        ]);
    }

    private function grantAccess(User $user, Application $application): void
    {
        $user->applications()->attach($application->id, ['granted_at' => now()]);
    }

    /**
     * @param  array<string, string>  $overrides
     * @return array<string, string>
     */
    private function authorizeQuery(Application $application, array $overrides = []): array
    {
        $pkce = $this->generatePkceChallenge();

        return array_filter([
            'response_type' => 'code',
            'client_id' => $application->client_id,
            'redirect_uri' => $this->redirectUri,
            'scope' => 'openid',
            'state' => 'state-123',
            'code_challenge' => $pkce['challenge'],
            'code_challenge_method' => 'S256',
            ...$overrides,
        ], fn (?string $value): bool => $value !== null);
    }

    private function authorize(User $user, Application $application, array $overrides = []): TestResponse
    {
        return $this->actingAs($user, 'web')
            ->get('/oauth/authorize?'.http_build_query($this->authorizeQuery($application, $overrides)));
    }

    /**
     * @return array<string, string>
     */
    private function redirectQuery(TestResponse $response): array
    {
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);

        return $query;
    }

    private function assertAccessDeniedLogged(User $user, Application $application): void
    {
        $log = AuthenticationLog::query()->where('user_id', $user->id)->where('event', 'oauth_access_denied')->sole();

        $this->assertFalse($log->success);
        $this->assertSame($application->id, $log->metadata['application_id'] ?? null);
    }

    #[Test]
    public function it_does_not_approve_when_the_user_cancels_consent(): void
    {
        $application = $this->createApp();
        $this->grantAccess($this->user, $application);
        $consent = $this->authorize($this->user, $application)->assertOk();

        preg_match_all('/<form[^>]*action="([^"]+)"[^>]*>(.*?)<\/form>/s', $consent->getContent(), $forms, PREG_SET_ORDER);
        $cancelForm = collect($forms)->first(fn (array $form): bool => str_contains($form[2], 'Cancel'));
        preg_match_all('/<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"/', $cancelForm[2], $inputs, PREG_SET_ORDER);
        $fields = collect($inputs)->mapWithKeys(fn (array $input): array => [$input[1] => html_entity_decode($input[2])])->all();

        $response = $this->post(html_entity_decode($cancelForm[1]), $fields);

        $this->assertSame('DELETE', $fields['_method'] ?? null);
        $response->assertRedirect();
        $this->assertSame('access_denied', $this->redirectQuery($response)['error'] ?? null);
        $this->assertDatabaseCount('oauth_auth_codes', 0);
    }

    #[Test]
    public function it_denies_a_user_from_another_organization(): void
    {
        $application = $this->createApp();
        $outsider = User::factory()->create();
        $this->grantAccess($outsider, $application);

        $response = $this->authorize($outsider, $application);

        $response->assertForbidden();
        $response->assertViewIs('oauth.access-denied');
        $this->assertDatabaseCount('oauth_auth_codes', 0);
        $this->assertAccessDeniedLogged($outsider, $application);
    }

    #[Test]
    public function it_denies_a_user_without_access_to_the_application(): void
    {
        $application = $this->createApp(['auto_approve' => true], ['name' => '<script>alert(1)</script>']);

        $response = $this->authorize($this->user, $application);

        $response->assertForbidden();
        $response->assertViewIs('oauth.access-denied');
        $response->assertSee('&lt;script&gt;', false);
        $response->assertDontSee('<script>alert(1)</script>', false);
        $this->assertDatabaseCount('oauth_auth_codes', 0);
        $this->assertAccessDeniedLogged($this->user, $application);
    }

    #[Test]
    public function it_skips_consent_when_auto_approve_is_on(): void
    {
        $application = $this->createApp(['auto_approve' => true]);
        $this->grantAccess($this->user, $application);

        $response = $this->authorize($this->user, $application);

        $response->assertRedirect();
        $query = $this->redirectQuery($response);
        $this->assertNotEmpty($query['code'] ?? null);
        $this->assertSame('state-123', $query['state'] ?? null);
        $this->assertDatabaseCount('oauth_auth_codes', 1);
    }

    #[Test]
    public function it_signs_out_a_deactivated_user_instead_of_issuing_a_code(): void
    {
        $application = $this->createApp(['auto_approve' => true]);
        $this->grantAccess($this->user, $application);
        $this->user->update(['is_active' => false]);

        $response = $this->authorize($this->user, $application);

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'This account has been deactivated.']);
        $this->assertGuest('web');
        $this->assertDatabaseCount('oauth_auth_codes', 0);
    }

    #[Test]
    public function it_does_not_approve_for_a_user_deactivated_on_the_consent_screen(): void
    {
        $application = $this->createApp();
        $this->grantAccess($this->user, $application);
        $consent = $this->authorize($this->user, $application)->assertOk();
        preg_match('/name="auth_token" value="([^"]+)"/', $consent->getContent(), $token);
        $this->user->update(['is_active' => false]);

        $response = $this->post('/oauth/authorize', ['state' => 'state-123', 'client_id' => $application->client_id, 'auth_token' => $token[1] ?? '']);

        $response->assertRedirect(route('login'));
        $this->assertGuest('web');
        $this->assertDatabaseCount('oauth_auth_codes', 0);
    }

    #[Test]
    public function it_shows_consent_when_auto_approve_is_off(): void
    {
        $application = $this->createApp(['auto_approve' => false]);
        $this->grantAccess($this->user, $application);

        $response = $this->authorize($this->user, $application);

        $response->assertOk();
        $response->assertViewIs('passport.authorize');
        $this->assertDatabaseCount('oauth_auth_codes', 0);
    }

    #[Test]
    public function it_requires_s256_pkce_when_the_application_requires_pkce(): void
    {
        $application = $this->createApp(['require_pkce' => true]);
        $this->grantAccess($this->user, $application);

        foreach ([['code_challenge_method' => 'plain'], ['code_challenge_method' => null]] as $overrides) {
            $response = $this->authorize($this->user, $application, $overrides);

            $response->assertRedirect();
            $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
            $this->assertStringStartsWith($this->redirectUri.'?', (string) $response->headers->get('Location'));
            $this->assertSame([
                'error' => 'invalid_request',
                'error_description' => 'S256 PKCE required',
                'state' => 'state-123',
            ], $this->redirectQuery($response));
        }

        $this->assertDatabaseCount('oauth_auth_codes', 0);
    }

    #[Test]
    public function it_requires_s256_pkce_by_default(): void
    {
        $application = $this->createApp();
        $this->grantAccess($this->user, $application);

        $response = $this->authorize($this->user, $application, ['code_challenge' => null, 'code_challenge_method' => null]);

        $response->assertRedirect();
        $this->assertSame('invalid_request', $this->redirectQuery($response)['error'] ?? null);
    }

    #[Test]
    public function it_returns_400_instead_of_redirecting_a_pkce_error_to_an_unregistered_uri(): void
    {
        $application = $this->createApp(['require_pkce' => true]);
        $this->grantAccess($this->user, $application);

        foreach (['https://evil.example.com/callback', $this->redirectUri.'/extra', null] as $redirectUri) {
            $response = $this->authorize($this->user, $application, [
                'redirect_uri' => $redirectUri,
                'code_challenge_method' => 'plain',
            ]);

            $response->assertStatus(400);
            $this->assertNull($response->headers->get('Location'));
        }
    }

    private function assertS256PkceRequired(TestResponse $response): void
    {
        $response->assertRedirect();
        $this->assertSame([
            'error' => 'invalid_request',
            'error_description' => 'S256 PKCE required',
            'state' => 'state-123',
        ], $this->redirectQuery($response));
    }

    #[Test]
    public function it_rejects_s256_without_a_code_challenge(): void
    {
        $application = $this->createApp(['require_pkce' => true, 'auto_approve' => true]);
        $this->grantAccess($this->user, $application);

        $response = $this->authorize($this->user, $application, ['code_challenge' => null]);

        $this->assertS256PkceRequired($response);
        $this->assertDatabaseCount('oauth_auth_codes', 0);
    }

    #[Test]
    public function it_rejects_a_malformed_code_challenge(): void
    {
        $application = $this->createApp(['require_pkce' => true, 'auto_approve' => true]);
        $this->grantAccess($this->user, $application);

        foreach ([str_repeat('a', 42), str_repeat('a', 129), str_repeat('a', 40).'+/=', 'a'] as $challenge) {
            $response = $this->authorize($this->user, $application, ['code_challenge' => $challenge]);

            $this->assertS256PkceRequired($response);
        }

        $this->assertDatabaseCount('oauth_auth_codes', 0);
    }

    #[Test]
    public function it_enforces_access_on_head_requests(): void
    {
        $application = $this->createApp(['auto_approve' => true]);

        $response = $this->actingAs($this->user, 'web')
            ->call('HEAD', '/oauth/authorize?'.http_build_query($this->authorizeQuery($application)));

        $response->assertForbidden();
        $this->assertDatabaseCount('oauth_auth_codes', 0);
        $this->assertAccessDeniedLogged($this->user, $application);
    }

    #[Test]
    public function it_allows_no_pkce_for_a_confidential_client_when_require_pkce_is_off(): void
    {
        $application = $this->createApp(['require_pkce' => false]);
        $this->grantAccess($this->user, $application);

        $response = $this->authorize($this->user, $application, ['code_challenge' => null, 'code_challenge_method' => null]);

        $response->assertOk();
        $response->assertViewIs('passport.authorize');
    }

    #[Test]
    public function it_rejects_an_active_client_without_an_application(): void
    {
        $client = Passport::client()->newQuery()->forceCreate([
            'name' => 'Hand-made client',
            'secret' => 'hand-made-secret',
            'redirect' => $this->redirectUri,
            'personal_access_client' => false,
            'password_client' => false,
            'revoked' => false,
        ]);
        $pkce = $this->generatePkceChallenge();

        $response = $this->actingAs($this->user, 'web')->getJson('/oauth/authorize?'.http_build_query([
            'response_type' => 'code',
            'client_id' => $client->id,
            'redirect_uri' => $this->redirectUri,
            'scope' => 'openid',
            'state' => 'state-123',
            'code_challenge' => $pkce['challenge'],
            'code_challenge_method' => 'S256',
        ]));

        $response->assertStatus(401)->assertJsonPath('error', 'invalid_client');
        $this->assertNull($response->headers->get('Location'));
        $this->assertDatabaseCount('oauth_auth_codes', 0);
    }

    #[Test]
    public function it_rejects_an_inactive_application_at_authorize(): void
    {
        $application = $this->createApp(attributes: ['is_active' => false]);
        $this->grantAccess($this->user, $application);

        $response = $this->actingAs($this->user, 'web')
            ->getJson('/oauth/authorize?'.http_build_query($this->authorizeQuery($application)));

        $response->assertStatus(401)->assertJsonPath('error', 'invalid_client');
        $this->assertDatabaseCount('oauth_auth_codes', 0);
    }

    #[Test]
    public function it_reads_string_settings_from_the_panel_as_booleans(): void
    {
        $cases = [
            ['auto_approve', 'false', false], ['auto_approve', 'true', true], ['auto_approve', 'garbage', false],
            ['require_pkce', 'false', false], ['require_pkce', 'true', true], ['require_pkce', 'garbage', true],
        ];

        foreach ($cases as [$key, $value, $expected]) {
            $application = $this->createApp([$key => $value]);
            $actual = $key === 'auto_approve' ? $application->autoApproves() : $application->requiresPkce();

            $this->assertSame($expected, $actual, "{$key}={$value}");
        }
    }

    #[Test]
    public function it_applies_string_false_settings_at_authorize(): void
    {
        $application = $this->createApp(['auto_approve' => 'false', 'require_pkce' => 'false']);
        $this->grantAccess($this->user, $application);

        $this->authorize($this->user, $application)->assertOk()->assertViewIs('passport.authorize');
        $this->authorize($this->user, $application, ['code_challenge' => null, 'code_challenge_method' => null])
            ->assertOk()->assertViewIs('passport.authorize');
    }

    #[Test]
    public function it_keeps_pkce_required_for_a_garbage_require_pkce_setting(): void
    {
        $application = $this->createApp(['require_pkce' => 'garbage']);
        $this->grantAccess($this->user, $application);

        $response = $this->authorize($this->user, $application, ['code_challenge' => null, 'code_challenge_method' => null]);

        $this->assertS256PkceRequired($response);
    }

    #[Test]
    public function it_always_requires_pkce_for_a_public_client(): void
    {
        $application = $this->createApp(['client_type' => 'public', 'require_pkce' => 'false']);

        $this->assertTrue($application->requiresPkce());
    }
}
