<?php

namespace Tests\Integration\OAuth;

use App\Models\Application;
use App\Models\Organization;
use App\Models\User;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\TransientToken;
use PHPUnit\Framework\Attributes\Test;
use stdClass;
use Tests\Integration\IntegrationTestCase;

class IdTokenTest extends IntegrationTestCase
{
    private string $redirectUri = 'https://app.example.com/callback';

    private string $secret = 'id-token-client-secret';

    private Organization $organization;

    private User $user;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create();
        $this->user = $this->createOrganizationUser();
    }

    private function createOrganizationUser(): User
    {
        return User::factory()->create([
            'organization_id' => $this->organization->id,
            'password' => Hash::make('secret-password'),
            'email_verified_at' => now(),
            'mfa_methods' => null,
        ]);
    }

    /**
     * @param  list<string>  $grantTypes
     * @param  list<User>  $users
     */
    private function createApp(array $grantTypes = ['authorization_code', 'refresh_token'], array $users = []): Application
    {
        $application = Application::factory()->create([
            'organization_id' => $this->organization->id,
            'redirect_uris' => [$this->redirectUri],
            'allowed_grant_types' => $grantTypes,
            'client_secret' => $this->secret,
            'settings' => ['auto_approve' => true],
        ]);

        foreach ([$this->user, ...$users] as $user) {
            $user->applications()->attach($application->id, ['granted_at' => now()]);
        }

        return $application;
    }

    /**
     * @param  array<string, string>  $overrides
     * @return array{code: string, verifier: string}
     */
    private function authorize(Application $application, array $overrides = [], ?User $user = null): array
    {
        $pkce = $this->generatePkceChallenge();

        if ($user !== null) {
            $this->actingAs($user, 'web');
        }

        $response = $this->get('/oauth/authorize?'.http_build_query([
            'response_type' => 'code',
            'client_id' => $application->client_id,
            'redirect_uri' => $this->redirectUri,
            'scope' => 'openid',
            'state' => 'state-123',
            'code_challenge' => $pkce['challenge'],
            'code_challenge_method' => 'S256',
            ...$overrides,
        ]));

        $response->assertRedirect();
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertIsString($query['code'] ?? null);

        return ['code' => $query['code'], 'verifier' => $pkce['verifier']];
    }

    /**
     * @param  array{code: string, verifier: string}  $authorization
     */
    private function exchange(Application $application, array $authorization): TestResponse
    {
        return $this->postJson('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => $application->client_id,
            'client_secret' => $this->secret,
            'code' => $authorization['code'],
            'redirect_uri' => $this->redirectUri,
            'code_verifier' => $authorization['verifier'],
        ]);
    }

    private function decode(string $idToken, ?stdClass &$headers = null): stdClass
    {
        $keys = JWK::parseKeySet($this->getJson('/api/v1/oauth/jwks')->json());
        JWT::$timestamp = now()->timestamp;

        try {
            return JWT::decode($idToken, $keys, $headers);
        } finally {
            JWT::$timestamp = null;
        }
    }

    #[Test]
    public function it_returns_an_id_token_for_the_openid_scope(): void
    {
        $this->freezeTime();
        $application = $this->createApp();
        $authorization = $this->authorize($application, ['scope' => 'openid profile email'], $this->user);

        $response = $this->exchange($application, $authorization);

        $response->assertOk();
        $headers = new stdClass;
        $claims = $this->decode($response->json('id_token'), $headers);
        $this->assertSame($this->getJson('/api/v1/oauth/jwks')->json('keys.0.kid'), $headers->kid);
        $this->assertSame('RS256', $headers->alg);
        $this->assertSame(rtrim(config('app.url'), '/'), $claims->iss);
        $this->assertSame($application->client_id, $claims->aud);
        $this->assertSame((string) $this->user->id, $claims->sub);
        $this->assertSame(now()->timestamp, $claims->iat);
        $this->assertSame($claims->iat + config('oauth.tokens.id_token_lifetime'), $claims->exp);
        $this->assertGreaterThan(now()->timestamp, $claims->exp);
        $this->assertSame($this->user->name, $claims->name);
        $this->assertSame($this->user->email, $claims->preferred_username);
        $this->assertSame($this->user->updated_at->timestamp, $claims->updated_at);
        $this->assertSame($this->user->email, $claims->email);
        $this->assertTrue($claims->email_verified);
        $this->assertSame($this->organization->id, $claims->organization_id);
        $this->assertObjectNotHasProperty('nonce', $claims);
        $this->assertObjectNotHasProperty('auth_time', $claims);
    }

    #[Test]
    public function it_echoes_the_nonce(): void
    {
        $application = $this->createApp();
        $authorization = $this->authorize($application, ['nonce' => 'nonce-abc'], $this->user);

        $response = $this->exchange($application, $authorization);

        $response->assertOk();
        $this->assertSame('nonce-abc', $this->decode($response->json('id_token'))->nonce);
    }

    #[Test]
    public function it_carries_the_sign_in_time_captured_at_authorize_as_auth_time(): void
    {
        $this->freezeTime();
        $signedInAt = now()->timestamp;
        $application = $this->createApp();
        $this->post('/login', ['email' => $this->user->email, 'password' => 'secret-password'])->assertRedirect();
        $this->travel(20)->minutes();
        $authorization = $this->authorize($application);
        $this->travel(2)->minutes();

        $response = $this->exchange($application, $authorization);

        $response->assertOk();
        $claims = $this->decode($response->json('id_token'));
        $this->assertSame($signedInAt, $claims->auth_time);
        $this->assertSame($signedInAt + 22 * 60, $claims->iat);
    }

    #[Test]
    public function it_omits_profile_and_email_claims_without_those_scopes(): void
    {
        $application = $this->createApp();
        $authorization = $this->authorize($application, [], $this->user);

        $response = $this->exchange($application, $authorization);

        $response->assertOk();
        $claims = $this->decode($response->json('id_token'));
        foreach (['name', 'preferred_username', 'updated_at', 'email', 'email_verified'] as $claim) {
            $this->assertObjectNotHasProperty($claim, $claims);
        }
        $this->assertSame((string) $this->user->id, $claims->sub);
        $this->assertSame($this->organization->id, $claims->organization_id);
    }

    #[Test]
    public function it_returns_no_id_token_without_the_openid_scope(): void
    {
        $application = $this->createApp();
        $authorization = $this->authorize($application, ['scope' => 'profile email'], $this->user);

        $response = $this->exchange($application, $authorization);

        $response->assertOk();
        $this->assertNotEmpty($response->json('access_token'));
        $response->assertJsonMissingPath('id_token');
    }

    #[Test]
    public function it_returns_no_id_token_for_client_credentials(): void
    {
        $application = $this->createApp(['client_credentials']);

        $response = $this->postJson('/oauth/token', [
            'grant_type' => 'client_credentials',
            'client_id' => $application->client_id,
            'client_secret' => $this->secret,
            'scope' => 'openid',
        ]);

        $response->assertOk();
        $this->assertNotEmpty($response->json('access_token'));
        $response->assertJsonMissingPath('id_token');
    }

    #[Test]
    public function it_returns_an_id_token_without_nonce_on_refresh(): void
    {
        $application = $this->createApp();
        $authorization = $this->authorize($application, ['nonce' => 'first-nonce', 'scope' => 'openid email'], $this->user);
        $tokens = $this->exchange($application, $authorization)->assertOk();

        $response = $this->postJson('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $application->client_id,
            'client_secret' => $this->secret,
            'refresh_token' => $tokens->json('refresh_token'),
        ]);

        $response->assertOk();
        $claims = $this->decode($response->json('id_token'));
        $this->assertSame((string) $this->user->id, $claims->sub);
        $this->assertSame($application->client_id, $claims->aud);
        $this->assertSame($this->user->email, $claims->email);
        $this->assertObjectNotHasProperty('nonce', $claims);
        $this->assertObjectNotHasProperty('auth_time', $claims);
    }

    #[Test]
    public function it_returns_no_token_for_a_reused_code(): void
    {
        $application = $this->createApp();
        $authorization = $this->authorize($application, ['nonce' => 'once'], $this->user);
        $this->exchange($application, $authorization)->assertOk();

        $response = $this->exchange($application, $authorization);

        $response->assertStatus(400);
        $response->assertJsonMissingPath('access_token');
        $response->assertJsonMissingPath('id_token');
    }

    #[Test]
    public function it_refuses_to_exchange_a_code_of_a_user_deactivated_after_issue(): void
    {
        $application = $this->createApp();
        $authorization = $this->authorize($application, [], $this->user);

        DB::table('users')->where('id', $this->user->id)->update(['is_active' => false]);

        $response = $this->exchange($application, $authorization);

        $response->assertStatus(400)->assertJson(['error' => 'invalid_grant']);
        $response->assertJsonMissingPath('id_token');
    }

    #[Test]
    public function it_revokes_outstanding_codes_on_deactivation(): void
    {
        $application = $this->createApp();
        $this->authorize($application, [], $this->user);

        $this->user->update(['is_active' => false]);

        $this->assertSame(0, DB::table('oauth_auth_codes')->where('user_id', $this->user->id)->where('revoked', false)->count());
    }

    #[Test]
    public function it_puts_a_different_nonce_in_each_of_two_parallel_flows(): void
    {
        $otherUser = $this->createOrganizationUser();
        $application = $this->createApp(users: [$otherUser]);
        $first = $this->authorize($application, ['nonce' => 'nonce-first'], $this->user);
        $second = $this->authorize($application, ['nonce' => 'nonce-second'], $otherUser);

        $secondResponse = $this->exchange($application, $second)->assertOk();
        $firstResponse = $this->exchange($application, $first)->assertOk();

        $firstClaims = $this->decode($firstResponse->json('id_token'));
        $secondClaims = $this->decode($secondResponse->json('id_token'));
        $this->assertSame('nonce-first', $firstClaims->nonce);
        $this->assertSame((string) $this->user->id, $firstClaims->sub);
        $this->assertSame('nonce-second', $secondClaims->nonce);
        $this->assertSame((string) $otherUser->id, $secondClaims->sub);
    }

    #[Test]
    public function it_returns_the_same_identity_claims_from_userinfo_as_the_id_token(): void
    {
        $this->user->forceFill(['profile' => ['avatar' => 'https://cdn.example.com/a.png']])->save();
        $application = $this->createApp();
        $authorization = $this->authorize($application, ['scope' => 'openid profile email', 'nonce' => 'n-1'], $this->user);
        $tokens = $this->exchange($application, $authorization);
        $tokens->assertOk();
        $idClaims = (array) $this->decode($tokens->json('id_token'));

        $userInfo = $this->withToken($tokens->json('access_token'))->getJson('/api/v1/oauth/userinfo');

        $userInfo->assertOk();
        $transient = ['iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce'];
        $this->assertEquals(array_diff_key($idClaims, array_flip($transient)), $userInfo->json());
        $this->assertSame('https://cdn.example.com/a.png', $userInfo->json('picture'));
        $this->assertSame($this->organization->name, $userInfo->json('organization_name'));
    }

    #[Test]
    public function it_returns_userinfo_for_a_transient_cookie_token(): void
    {
        $this->user->withAccessToken(new TransientToken);
        $this->actingAs($this->user, 'api');

        $response = $this->getJson('/api/v1/oauth/userinfo');

        $response->assertOk();
        $this->assertSame($this->user->email, $response->json('email'));
        $this->assertSame($this->user->name, $response->json('name'));
    }

    #[Test]
    public function it_returns_no_id_token_for_the_password_grant(): void
    {
        $application = $this->createApp(['password']);

        $this->postJson('/oauth/token', [
            'grant_type' => 'password',
            'client_id' => $application->client_id,
            'client_secret' => $this->secret,
            'username' => $this->user->email,
            'password' => 'secret-password',
            'scope' => 'openid profile',
        ])->assertOk()->assertJsonStructure(['access_token'])->assertJsonMissingPath('id_token');
    }
}
