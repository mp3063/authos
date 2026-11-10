<?php

namespace Tests\Integration\OAuth;

use App\Models\Application;
use App\Models\Organization;
use App\Models\User;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;
use stdClass;
use Tests\Integration\IntegrationTestCase;

class OidcConformanceTest extends IntegrationTestCase
{
    private string $redirectUri = 'https://rp.example.com/callback';

    private string $postLogoutRedirectUri = 'https://rp.example.com/signed-out';

    private string $password = 'conformance-password';

    private User $user;

    /**
     * @var array<string, mixed>
     */
    private array $discovery;

    protected function setUp(): void
    {
        parent::setUp();

        $this->user = User::factory()->create([
            'organization_id' => Organization::factory()->create()->id,
            'password' => Hash::make($this->password),
            'email_verified_at' => now(),
            'mfa_methods' => null,
        ]);
    }

    #[Test]
    public function it_completes_a_full_relying_party_flow_using_only_discovery(): void
    {
        $this->discover();
        $this->assertContains('none', $this->discovery['token_endpoint_auth_methods_supported']);
        $application = $this->createApp(['client_type' => 'public']);

        $this->runRelyingPartyFlow($application, fn (array $parameters): TestResponse => $this->post(
            $this->path('token_endpoint'),
            [...$parameters, 'client_id' => $application->client_id],
        ));
    }

    #[Test]
    public function it_completes_the_flow_for_a_confidential_client_with_client_secret_basic(): void
    {
        $this->discover();
        $this->assertContains('client_secret_basic', $this->discovery['token_endpoint_auth_methods_supported']);
        $application = $this->createApp();
        $credentials = base64_encode(urlencode($application->client_id).':'.urlencode((string) $application->plainSecret));

        $this->runRelyingPartyFlow($application, fn (array $parameters): TestResponse => tap(
            $this->withHeader('Authorization', 'Basic '.$credentials)->post($this->path('token_endpoint'), $parameters),
            fn () => $this->flushHeaders(),
        ));
    }

    /**
     * @param  callable(array<string, string>): TestResponse  $tokenRequest
     */
    private function runRelyingPartyFlow(Application $application, callable $tokenRequest): void
    {
        $nonce = 'nonce-'.bin2hex(random_bytes(8));
        $pkce = $this->generatePkceChallenge();
        $authorizeUrl = $this->authorizeUrl($application, $pkce['challenge'], $nonce);

        $code = $this->signInAndApprove($authorizeUrl);

        $tokens = $tokenRequest([
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->redirectUri,
            'code_verifier' => $pkce['verifier'],
        ])->assertOk();
        $idToken = $tokens->json('id_token');
        $claims = $this->verifyIdToken($idToken, $application);
        $this->assertSame($nonce, $claims->nonce);

        $userinfo = $this->withToken($tokens->json('access_token'))->getJson($this->path('userinfo_endpoint'));
        $this->flushHeaders();
        $userinfo->assertOk();
        $this->assertSame($claims->sub, $userinfo->json('sub'));
        $this->assertSame((string) $this->user->id, $userinfo->json('sub'));

        $refreshed = $tokenRequest([
            'grant_type' => 'refresh_token',
            'refresh_token' => $tokens->json('refresh_token'),
        ])->assertOk();
        $this->assertNotSame($tokens->json('refresh_token'), $refreshed->json('refresh_token'));
        $this->assertIsString($refreshed->json('id_token'));
        $this->assertNotSame($idToken, $refreshed->json('id_token'));
        $this->assertSame($claims->sub, $this->verifyIdToken($refreshed->json('id_token'), $application)->sub);

        $logout = $this->get($this->path('end_session_endpoint').'?'.http_build_query([
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => $this->postLogoutRedirectUri,
            'state' => 'logout-state',
        ]));
        $logout->assertRedirect($this->postLogoutRedirectUri.'?state=logout-state');

        $this->assertGuest('web');
        $this->get($this->pathOf($authorizeUrl))->assertRedirect(route('login'));
    }

    private function signInAndApprove(string $authorizeUrl): string
    {
        $toLogin = $this->get($this->pathOf($authorizeUrl));
        $toLogin->assertRedirect(route('login'));

        $backToAuthorize = $this->post($this->pathOf((string) $toLogin->headers->get('Location')), [
            'email' => $this->user->email,
            'password' => $this->password,
        ]);
        $backToAuthorize->assertRedirect();
        $intended = (string) $backToAuthorize->headers->get('Location');
        $this->assertStringStartsWith($this->discovery['authorization_endpoint'].'?', $intended);

        $consent = $this->get($this->pathOf($intended));
        $consent->assertOk();
        $this->assertSame(1, preg_match('/<form method="post" action="([^"]+)">(.*?)<\/form>/s', $consent->getContent(), $form));
        preg_match_all('/<input type="hidden" name="([^"]+)" value="([^"]*)">/', $form[2], $inputs, PREG_SET_ORDER);
        $fields = [];
        foreach ($inputs as [, $name, $value]) {
            $fields[$name] = html_entity_decode($value);
        }

        $callback = $this->post($this->pathOf(html_entity_decode($form[1])), $fields);

        $callback->assertRedirect();
        $location = (string) $callback->headers->get('Location');
        $this->assertStringStartsWith($this->redirectUri.'?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        $this->assertSame('rp-state', $query['state'] ?? null);
        $this->assertIsString($query['code'] ?? null);

        return $query['code'];
    }

    private function verifyIdToken(string $idToken, Application $application): stdClass
    {
        $this->assertContains('RS256', $this->discovery['id_token_signing_alg_values_supported']);
        $keys = JWK::parseKeySet($this->getJson($this->path('jwks_uri'))->assertOk()->json());

        $claims = JWT::decode($idToken, $keys);

        $this->assertSame($this->discovery['issuer'], $claims->iss);
        $this->assertSame($application->client_id, $claims->aud);
        $this->assertSame((string) $this->user->id, $claims->sub);
        $this->assertGreaterThan(time(), $claims->exp);

        return $claims;
    }

    private function discover(): void
    {
        $this->discovery = $this->getJson('/.well-known/openid-configuration')->assertOk()->json();

        $this->assertContains('code', $this->discovery['response_types_supported']);
        $this->assertContains('authorization_code', $this->discovery['grant_types_supported']);
        $this->assertContains('refresh_token', $this->discovery['grant_types_supported']);
        $this->assertContains('openid', $this->discovery['scopes_supported']);
        $this->assertContains('S256', $this->discovery['code_challenge_methods_supported']);
    }

    private function authorizeUrl(Application $application, string $challenge, string $nonce): string
    {
        return $this->discovery['authorization_endpoint'].'?'.http_build_query([
            'response_type' => 'code',
            'client_id' => $application->client_id,
            'redirect_uri' => $this->redirectUri,
            'scope' => 'openid profile email',
            'state' => 'rp-state',
            'nonce' => $nonce,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ]);
    }

    private function path(string $endpoint): string
    {
        return $this->pathOf($this->discovery[$endpoint]);
    }

    private function pathOf(string $url): string
    {
        $base = rtrim(config('app.url'), '/');
        $this->assertStringStartsWith($base.'/', $url);

        return substr($url, strlen($base));
    }

    /**
     * @param  array<string, mixed>  $settings
     */
    private function createApp(array $settings = []): Application
    {
        $application = Application::factory()->create([
            'organization_id' => $this->user->organization_id,
            'redirect_uris' => [$this->redirectUri],
            'post_logout_redirect_uris' => [$this->postLogoutRedirectUri],
            'allowed_grant_types' => ['authorization_code', 'refresh_token'],
            'settings' => ['auto_approve' => false, ...$settings],
        ]);

        $this->user->applications()->attach($application->id, ['granted_at' => now()]);

        return $application;
    }
}
