<?php

namespace Tests\Integration\OAuth;

use App\Models\Application;
use App\Models\User;
use App\Models\UserApplication;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ApplicationLoginCountTest extends IntegrationTestCase
{
    private const REDIRECT_URI = 'https://app.example.com/callback';

    private User $user;

    private Application $application;

    private Application $other;

    protected function setUp(): void
    {
        parent::setUp();

        $this->user = User::factory()->create();
        [$this->application, $this->other] = Application::factory()->count(2)->create([
            'organization_id' => $this->user->organization_id,
            'redirect_uris' => [self::REDIRECT_URI],
            'client_secret' => 'test-secret-123',
        ])->all();
        $this->user->applications()->attach([$this->application->id, $this->other->id], ['granted_at' => now()]);
    }

    #[Test]
    public function signing_in_to_an_application_counts_once_and_a_refresh_does_not(): void
    {
        $this->travelTo('2026-12-01 08:30:00');
        $tokens = $this->signIn();
        $this->assertLogins(1, '2026-12-01 08:30:00');

        $this->travelTo('2026-12-01 08:40:00');
        $this->postJson('/oauth/token', [
            'grant_type' => 'refresh_token',
            'refresh_token' => $tokens['refresh_token'],
            'client_id' => $this->application->client_id,
            'client_secret' => 'test-secret-123',
        ])->assertOk();
        $this->assertLogins(1, '2026-12-01 08:30:00');

        $this->travelTo('2026-12-02 09:00:00');
        session()->flush();
        $this->signIn();
        $this->assertLogins(2, '2026-12-02 09:00:00');

        $untouched = UserApplication::where('application_id', $this->other->id)->firstOrFail();
        $this->assertSame([0, null], [$untouched->login_count, $untouched->last_login_at]);
    }

    #[Test]
    public function a_silent_renewal_does_not_count(): void
    {
        $this->travelTo('2026-12-01 08:30:00');
        $this->signIn();
        $this->travelTo('2026-12-01 09:30:00');

        $this->signIn(['prompt' => 'none']);

        $this->assertLogins(1, '2026-12-01 08:30:00');
    }

    #[Test]
    public function the_password_grant_counts_and_is_logged(): void
    {
        $this->travelTo('2026-12-01 08:30:00');
        Client::findOrFail($this->application->client_id)->forceFill(['grant_types' => ['password', 'refresh_token']])->save();
        $input = ['grant_type' => 'password', 'client_id' => $this->application->client_id, 'client_secret' => 'test-secret-123', 'username' => $this->user->email, 'scope' => 'openid'];

        $this->postJson('/oauth/token', [...$input, 'password' => 'wrong'])->assertStatus(400);
        $this->assertDatabaseMissing('authentication_logs', ['user_id' => $this->user->id, 'event' => 'login_success']);

        $this->postJson('/oauth/token', [...$input, 'password' => 'password'])->assertOk();
        $this->assertLogins(1, '2026-12-01 08:30:00');
        $this->assertSame(1, $this->user->authenticationLogs()->where('event', 'login_success')->count());
    }

    #[Test]
    #[DataProvider('refusals')]
    public function the_password_grant_refuses_a_user_who_may_not_use_the_application(string $case): void
    {
        Client::findOrFail($this->application->client_id)->forceFill(['grant_types' => ['password', 'refresh_token']])->save();
        match ($case) {
            'no access' => $this->user->applications()->detach($this->application->id),
            'moved away' => $this->user->update(['organization_id' => $this->createOrganization()->id]),
            'inactive application' => $this->application->update(['is_active' => false]),
        };

        $this->postJson('/oauth/token', [
            'grant_type' => 'password',
            'client_id' => $this->application->client_id,
            'client_secret' => 'test-secret-123',
            'username' => $this->user->email,
            'password' => 'password',
            'scope' => 'openid',
        ])->assertClientError();

        $this->assertDatabaseMissing('oauth_access_tokens', ['user_id' => $this->user->id]);
        $this->assertDatabaseMissing('authentication_logs', ['user_id' => $this->user->id, 'event' => 'login_success']);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function refusals(): array
    {
        return ['no access' => ['no access'], 'moved away' => ['moved away'], 'inactive application' => ['inactive application']];
    }

    #[Test]
    public function a_consent_screen_opened_before_the_access_ended_gives_no_code(): void
    {
        $response = $this->actingAs($this->user, 'web')->get('/oauth/authorize?'.http_build_query([
            'response_type' => 'code',
            'client_id' => $this->application->client_id,
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => 'openid',
            'state' => 'state',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', 'verifier', true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
        ]))->assertOk();
        $this->assertSame(1, preg_match('/name="auth_token" value="([^"]+)"/', (string) $response->getContent(), $matches));
        $this->user->update(['organization_id' => $this->createOrganization()->id]);

        $response = $this->post('/oauth/authorize', ['state' => 'state', 'client_id' => $this->application->client_id, 'auth_token' => $matches[1], 'approve' => '1']);

        $this->assertStringContainsString('error=access_denied', (string) $response->headers->get('Location'));
        $this->assertDatabaseMissing('oauth_auth_codes', ['user_id' => $this->user->id]);
    }

    #[Test]
    public function a_user_without_a_grant_gets_no_row(): void
    {
        $stranger = User::factory()->create(['organization_id' => $this->user->organization_id]);

        UserApplication::recordLogin($stranger->id, $this->application->id);

        $this->assertDatabaseMissing('user_applications', ['user_id' => $stranger->id]);
    }

    private function assertLogins(int $count, string $time): void
    {
        $access = UserApplication::where('application_id', $this->application->id)->firstOrFail();

        $this->assertSame([$count, $time], [$access->login_count, $access->last_login_at?->toDateTimeString()]);
    }

    /**
     * @param  array<string, string>  $extra
     * @return array<string, mixed>
     */
    private function signIn(array $extra = []): array
    {
        $verifier = Str::random(64);
        $query = [
            'response_type' => 'code',
            'client_id' => $this->application->client_id,
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => 'openid',
            'state' => 'state',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
            ...$extra,
        ];

        $response = $this->actingAs($this->user, 'web')->get('/oauth/authorize?'.http_build_query($query));
        if (preg_match('/name="auth_token" value="([^"]+)"/', (string) $response->getContent(), $matches) === 1) {
            $response = $this->post('/oauth/authorize', ['state' => 'state', 'client_id' => $this->application->client_id, 'auth_token' => $matches[1], 'approve' => '1']);
        }
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $callback);

        return $this->postJson('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => $this->application->client_id,
            'client_secret' => 'test-secret-123',
            'code' => $callback['code'],
            'redirect_uri' => self::REDIRECT_URI,
            'code_verifier' => $verifier,
        ])->assertOk()->json();
    }
}
