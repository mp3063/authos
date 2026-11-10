<?php

namespace Tests\Integration\OAuth;

use App\Filament\Resources\ApplicationResource\Pages\CreateApplication;
use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\User;
use App\OAuth\SigningKey;
use DateTimeImmutable;
use Illuminate\Contracts\Foundation\Application as Container;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Builder;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class EndSessionTest extends IntegrationTestCase
{
    private string $redirectUri = 'https://app.test/callback';

    private string $secret = 'end-session-client-secret';

    private Organization $organization;

    private User $user;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create();
        $this->user = User::factory()->create([
            'organization_id' => $this->organization->id,
            'password' => Hash::make('secret-password'),
            'email_verified_at' => now(),
            'mfa_methods' => null,
        ]);
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    private function createApp(array $attributes = []): Application
    {
        $application = Application::factory()->create([
            'organization_id' => $this->organization->id,
            'redirect_uris' => [$this->redirectUri],
            'post_logout_redirect_uris' => ['https://app.test/bye'],
            'allowed_grant_types' => ['authorization_code', 'refresh_token'],
            'client_secret' => $this->secret,
            'settings' => ['auto_approve' => true],
            ...$attributes,
        ]);

        $this->user->applications()->attach($application->id, ['granted_at' => now()]);

        return $application;
    }

    private function issueIdToken(Application $application): string
    {
        $pkce = $this->generatePkceChallenge();
        $this->actingAs($this->user, 'web');

        $authorize = $this->get('/oauth/authorize?'.http_build_query([
            'response_type' => 'code',
            'client_id' => $application->client_id,
            'redirect_uri' => $this->redirectUri,
            'scope' => 'openid',
            'state' => 'state-123',
            'code_challenge' => $pkce['challenge'],
            'code_challenge_method' => 'S256',
        ]));
        parse_str((string) parse_url((string) $authorize->headers->get('Location'), PHP_URL_QUERY), $query);

        $tokens = $this->postJson('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => $application->client_id,
            'client_secret' => $this->secret,
            'code' => $query['code'],
            'redirect_uri' => $this->redirectUri,
            'code_verifier' => $pkce['verifier'],
        ]);
        $tokens->assertOk();

        return $tokens->json('id_token');
    }

    private function signHint(string $audience, string $issuer, string $privateKeyPem): string
    {
        return Builder::new(new JoseEncoder, ChainedFormatter::withUnixTimestampDates())
            ->issuedBy($issuer)
            ->relatedTo((string) $this->user->id)
            ->permittedFor($audience)
            ->issuedAt(new DateTimeImmutable('@'.now()->timestamp))
            ->expiresAt(new DateTimeImmutable('@'.(now()->timestamp + 3600)))
            ->getToken(new Sha256, InMemory::plainText($privateKeyPem))
            ->toString();
    }

    private function otherPrivateKeyPem(): string
    {
        $resource = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($resource, $pem);

        return $pem;
    }

    private function useRealCsrfVerification(): void
    {
        $this->app->bind(PreventRequestForgery::class, fn (Container $app) => new class($app, $app['encrypter']) extends PreventRequestForgery
        {
            protected function runningUnitTests(): bool
            {
                return false;
            }
        });
    }

    /**
     * @param  array<string, string>  $parameters
     */
    private function logout(array $parameters = []): TestResponse
    {
        return $this->get('/oauth/logout?'.http_build_query($parameters));
    }

    private function assertSignedOutWithoutRedirect(TestResponse $response): void
    {
        $response->assertOk();
        $response->assertViewIs('auth.signed-out');
        $response->assertHeaderMissing('Location');
        $this->assertGuest('web');
    }

    private function assertRefused(TestResponse $response): void
    {
        $response->assertStatus(400);
        $response->assertJson(['error' => 'invalid_request']);
        $response->assertHeaderMissing('Location');
        $this->assertAuthenticatedAs($this->user, 'web');
        $this->assertFalse(AuthenticationLog::where('event', 'logout')->exists());
    }

    #[Test]
    public function it_signs_out_and_redirects_to_a_registered_uri_with_state(): void
    {
        $application = $this->createApp();
        $hint = $this->issueIdToken($application);

        $response = $this->logout([
            'id_token_hint' => $hint,
            'post_logout_redirect_uri' => 'https://app.test/bye',
            'state' => 'a b&c',
        ]);

        $response->assertRedirect('https://app.test/bye?state=a+b%26c');
        $this->assertGuest('web');
        $log = AuthenticationLog::where('event', 'logout')->sole();
        $this->assertSame($this->user->id, $log->user_id);
        $this->assertSame($application->client_id, $log->metadata['client_id']);
    }

    #[Test]
    public function it_appends_state_to_a_registered_uri_that_has_a_query_string(): void
    {
        $application = $this->createApp(['post_logout_redirect_uris' => ['https://app.test/bye?from=idp']]);
        $hint = $this->issueIdToken($application);

        $response = $this->logout([
            'id_token_hint' => $hint,
            'post_logout_redirect_uri' => 'https://app.test/bye?from=idp',
            'state' => 's1',
        ]);

        $response->assertRedirect('https://app.test/bye?from=idp&state=s1');
        $this->assertGuest('web');
    }

    #[Test]
    public function it_redirects_a_guest_without_state_when_none_is_given(): void
    {
        $application = $this->createApp();

        $response = $this->logout(['client_id' => $application->client_id, 'post_logout_redirect_uri' => 'https://app.test/bye']);

        $response->assertRedirect('https://app.test/bye');
    }

    #[Test]
    public function it_does_not_redirect_to_an_unregistered_uri(): void
    {
        $application = $this->createApp();
        $hint = $this->issueIdToken($application);

        $response = $this->logout(['id_token_hint' => $hint, 'post_logout_redirect_uri' => 'https://evil.test/bye']);

        $this->assertSignedOutWithoutRedirect($response);
    }

    #[Test]
    public function it_does_not_redirect_to_a_uri_that_only_shares_a_prefix(): void
    {
        $application = $this->createApp();
        $hint = $this->issueIdToken($application);

        $response = $this->logout(['id_token_hint' => $hint, 'post_logout_redirect_uri' => 'https://app.test/bye.evil.test']);

        $this->assertSignedOutWithoutRedirect($response);
    }

    #[Test]
    public function it_accepts_an_expired_id_token_hint(): void
    {
        $application = $this->createApp();
        $hint = $this->issueIdToken($application);
        $this->travel(config('oauth.tokens.id_token_lifetime') + 600)->seconds();

        $response = $this->logout(['id_token_hint' => $hint, 'post_logout_redirect_uri' => 'https://app.test/bye']);

        $response->assertRedirect('https://app.test/bye');
        $this->assertGuest('web');
    }

    #[Test]
    public function it_rejects_an_id_token_hint_signed_by_another_key(): void
    {
        $application = $this->createApp();
        $this->actingAs($this->user, 'web');
        $hint = $this->signHint($application->client_id, rtrim(config('app.url'), '/'), $this->otherPrivateKeyPem());

        $response = $this->logout(['id_token_hint' => $hint, 'post_logout_redirect_uri' => 'https://app.test/bye']);

        $this->assertRefused($response);
    }

    #[Test]
    public function it_rejects_an_id_token_hint_from_another_issuer(): void
    {
        $application = $this->createApp();
        $this->actingAs($this->user, 'web');
        $hint = $this->signHint($application->client_id, 'https://other-issuer.test', SigningKey::privateKeyPem());

        $response = $this->logout(['id_token_hint' => $hint, 'post_logout_redirect_uri' => 'https://app.test/bye']);

        $this->assertRefused($response);
    }

    #[Test]
    public function it_rejects_a_malformed_id_token_hint(): void
    {
        $this->createApp();
        $this->actingAs($this->user, 'web');

        $response = $this->logout(['id_token_hint' => 'not-a-jwt', 'post_logout_redirect_uri' => 'https://app.test/bye']);

        $this->assertRefused($response);
    }

    #[Test]
    public function it_rejects_a_client_id_that_differs_from_the_hint(): void
    {
        $application = $this->createApp();
        $other = $this->createApp(['post_logout_redirect_uris' => ['https://other.test/bye']]);
        $hint = $this->issueIdToken($application);

        $response = $this->logout([
            'id_token_hint' => $hint,
            'client_id' => $other->client_id,
            'post_logout_redirect_uri' => 'https://other.test/bye',
        ]);

        $this->assertRefused($response);
    }

    #[Test]
    public function it_does_not_redirect_for_an_inactive_application(): void
    {
        $application = $this->createApp();
        $hint = $this->issueIdToken($application);
        $application->update(['is_active' => false]);

        $response = $this->logout(['id_token_hint' => $hint, 'post_logout_redirect_uri' => 'https://app.test/bye']);

        $this->assertSignedOutWithoutRedirect($response);
    }

    #[Test]
    public function it_treats_a_malformed_client_id_as_unknown(): void
    {
        $response = $this->logout(['client_id' => 'not-a-uuid', 'post_logout_redirect_uri' => 'https://app.test/bye']);

        $this->assertSignedOutWithoutRedirect($response);
    }

    #[Test]
    public function it_asks_a_signed_in_user_without_a_hint_to_confirm(): void
    {
        $this->actingAs($this->user, 'web');

        $response = $this->get('/oauth/logout');

        $response->assertOk();
        $response->assertViewIs('auth.confirm-sign-out');
        $response->assertSee('action="'.route('oidc.logout.confirm').'"', false);
        $this->assertAuthenticatedAs($this->user, 'web');
        $this->assertFalse(AuthenticationLog::where('event', 'logout')->exists());
    }

    #[Test]
    public function it_asks_for_confirmation_when_the_hint_belongs_to_another_user(): void
    {
        $application = $this->createApp();
        $hint = $this->issueIdToken($application);
        $other = User::factory()->create(['organization_id' => $this->organization->id]);
        $this->actingAs($other, 'web');

        $response = $this->logout([
            'id_token_hint' => $hint,
            'post_logout_redirect_uri' => 'https://app.test/bye',
            'state' => '"><script>',
        ]);

        $response->assertOk();
        $response->assertViewIs('auth.confirm-sign-out');
        $response->assertHeaderMissing('Location');
        $response->assertSee('name="client_id" value="'.$application->client_id.'"', false);
        $response->assertSee('name="state" value="&quot;&gt;&lt;script&gt;"', false);
        $this->assertAuthenticatedAs($other, 'web');
    }

    #[Test]
    public function it_signs_out_after_the_user_confirms(): void
    {
        $this->useRealCsrfVerification();
        $this->actingAs($this->user, 'web');

        $response = $this->withSession(['_token' => 'confirm-token'])->post('/oauth/logout/confirm', ['_token' => 'confirm-token']);

        $this->assertSignedOutWithoutRedirect($response);
        $this->assertNull(AuthenticationLog::where('event', 'logout')->sole()->metadata['client_id']);
    }

    #[Test]
    public function it_redirects_with_state_after_the_user_confirms(): void
    {
        $application = $this->createApp();
        $this->actingAs($this->user, 'web');

        $response = $this->post('/oauth/logout/confirm', [
            'client_id' => $application->client_id,
            'post_logout_redirect_uri' => 'https://app.test/bye',
            'state' => 'confirmed',
        ]);

        $response->assertRedirect('https://app.test/bye?state=confirmed');
        $this->assertGuest('web');
        $this->assertSame($application->client_id, AuthenticationLog::where('event', 'logout')->sole()->metadata['client_id']);
    }

    #[Test]
    public function it_rejects_a_confirmation_without_a_csrf_token(): void
    {
        $this->useRealCsrfVerification();
        $this->actingAs($this->user, 'web');

        $response = $this->withHeader('Sec-Fetch-Site', 'cross-site')->post('/oauth/logout/confirm');

        $response->assertStatus(419);
        $this->assertAuthenticatedAs($this->user, 'web');
    }

    #[Test]
    public function it_accepts_a_cross_site_post_without_a_csrf_token(): void
    {
        $application = $this->createApp();
        $hint = $this->issueIdToken($application);
        $this->useRealCsrfVerification();
        $this->withHeader('Sec-Fetch-Site', 'cross-site')->post('/logout')->assertStatus(419);

        $response = $this->withHeader('Sec-Fetch-Site', 'cross-site')->post('/oauth/logout', [
            'id_token_hint' => $hint,
            'post_logout_redirect_uri' => 'https://app.test/bye',
            'state' => 'posted',
        ]);

        $response->assertRedirect('https://app.test/bye?state=posted');
        $this->assertGuest('web');
    }

    #[Test]
    public function it_sends_a_post_without_a_session_to_the_get_endpoint_with_its_parameters(): void
    {
        $application = $this->createApp();
        $hint = $this->issueIdToken($application);
        $this->app['auth']->forgetGuards();
        $parameters = [
            'id_token_hint' => $hint,
            'client_id' => $application->client_id,
            'post_logout_redirect_uri' => 'https://app.test/bye',
            'state' => 'a b&c',
        ];

        $response = $this->withHeader('Sec-Fetch-Site', 'cross-site')->post('/oauth/logout', $parameters);

        $response->assertStatus(303);
        $location = (string) $response->headers->get('Location');
        $this->assertSame(url('/oauth/logout'), strtok($location, '?'));
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        $this->assertSame($parameters, $query);
        $this->assertFalse(AuthenticationLog::where('event', 'logout')->exists());

        $this->get($location)->assertRedirect('https://app.test/bye?state=a+b%26c');
    }

    #[Test]
    public function it_saves_post_logout_uris_from_the_api_and_panel(): void
    {
        $owner = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner', 'api');

        $created = $this->actingAsApiUserWithToken($owner)->postJson('/api/v1/applications', [
            'name' => 'Logout App',
            'redirect_uris' => ['https://logout.example.com/cb'],
            'post_logout_redirect_uris' => ['https://logout.example.com/bye'],
            'allowed_grant_types' => ['authorization_code'],
        ]);
        $updated = $this->actingAsApiUserWithToken($owner)->putJson('/api/v1/applications/'.$created->json('data.id'), [
            'post_logout_redirect_uris' => ['https://logout.example.com/after'],
        ]);
        $invalid = $this->actingAsApiUserWithToken($owner)->putJson('/api/v1/applications/'.$created->json('data.id'), [
            'post_logout_redirect_uris' => ['not a url'],
        ]);

        $created->assertCreated();
        $this->assertSame(['https://logout.example.com/bye'], $created->json('data.post_logout_redirect_uris'));
        $updated->assertOk();
        $this->assertSame(['https://logout.example.com/after'], $updated->json('data.post_logout_redirect_uris'));
        $invalid->assertUnprocessable();
        $this->assertSame(['https://logout.example.com/after'], Application::findOrFail($created->json('data.id'))->post_logout_redirect_uris);

        $this->actingAs($this->createUser(['organization_id' => $this->organization->id], 'Organization Owner', 'web'), 'web');
        Livewire::test(CreateApplication::class)
            ->fillForm([
                'name' => 'Panel Logout App',
                'redirect_uris' => ['https://panel.example.com/cb'],
                'post_logout_redirect_uris' => ['https://panel.example.com/bye'],
            ])
            ->call('create')
            ->assertHasNoFormErrors();

        $this->assertSame(['https://panel.example.com/bye'], Application::where('name', 'Panel Logout App')->firstOrFail()->post_logout_redirect_uris);
    }
}
