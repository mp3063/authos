<?php

namespace Tests\Integration\Auth;

use App\Models\AccountLockout;
use App\Models\AuthenticationLog;
use App\Models\IpBlocklist;
use App\Models\Organization;
use App\Models\SocialAccount;
use App\Models\User;
use App\Services\SocialAuthService;
use Exception;
use Filament\Notifications\Notification;
use Illuminate\Testing\TestResponse;
use Laravel\Socialite\Facades\Socialite;
use Mockery;
use Mockery\MockInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\PermissionRegistrar;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class HostedSocialLoginTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    protected function setUp(): void
    {
        parent::setUp();

        config(['services.hosted_social_login' => true]);
        config(['services.google' => [
            'client_id' => 'google-client-id',
            'client_secret' => 'google-client-secret',
            'redirect' => url('/auth/social/google/callback'),
        ]]);
    }

    #[Test]
    public function it_returns_to_authorize_after_social_sign_in(): void
    {
        $this->freezeTime();
        $user = $this->linkedUser();
        $authorizeUrl = $this->authorizeUrl();
        $this->partialMock(SocialAuthService::class, fn (MockInterface $mock) => $mock->shouldReceive('getAvailableProviders')->andReturn([
            'google' => ['name' => 'Google', 'enabled' => true, 'icon' => 'fab fa-google', 'color' => '#db4437'],
            'github' => ['name' => 'GitHub', 'enabled' => false, 'icon' => 'fab fa-github', 'color' => '#333'],
        ]));
        $buttonUrl = url('/auth/social/google').'?'.http_build_query(['return_to' => $authorizeUrl]);

        $this->withSession(['url.intended' => $authorizeUrl])->get('/login')
            ->assertOk()
            ->assertSee($buttonUrl)
            ->assertSee('Google')
            ->assertDontSee('/auth/social/github');
        $this->useRealSocialAuthService();
        $state = $this->stateFromProviderRedirect($this->get($buttonUrl));
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect($authorizeUrl);
        $this->assertAuthenticatedAs($user, 'web');
        $this->assertSame(now()->timestamp, session('auth_time'));
        $log = AuthenticationLog::where('user_id', $user->id)->whereIn('event', AuthenticationLog::SUCCESSFUL_SIGN_INS)->sole();
        $this->assertSame(['login_success', 'google'], [$log->event, $log->metadata['provider'] ?? null]);
    }

    #[Test]
    public function it_challenges_mfa_after_social_sign_in(): void
    {
        $user = $this->linkedUser(User::factory()->withMfa()->create());
        $authorizeUrl = $this->authorizeUrl();
        $state = $this->startSocialSignIn($authorizeUrl);
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login.mfa'));
        $this->assertGuest('web');
        $this->post('/login/mfa', ['code' => $this->totpCodeFor($user)])->assertRedirect($authorizeUrl);
        $this->assertAuthenticatedAs($user, 'web');
    }

    #[Test]
    public function it_sends_a_linked_social_user_who_must_enrol_to_mfa_setup(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = $this->linkedUser(User::factory()->forOrganization($organization)->create());
        $authorizeUrl = $this->authorizeUrl();
        $state = $this->startSocialSignIn($authorizeUrl);
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('mfa.setup'));
        $this->assertSame($user->id, session('login.mfa_setup_user_id'));
        $this->assertSame($authorizeUrl, session('url.intended'));
        $this->assertGuest('web');
    }

    /**
     * @return array<string, array{\Closure(): User}>
     */
    public static function unlinkedEmailMatches(): array
    {
        return [
            'without mfa' => [fn (): User => User::factory()->create()],
            'with mfa' => [fn (): User => User::factory()->withMfa()->create()],
            'who must enrol' => [fn (): User => User::factory()
                ->forOrganization(Organization::factory()->create(['settings' => ['require_mfa' => true]]))
                ->create()],
        ];
    }

    #[Test]
    #[DataProvider('unlinkedEmailMatches')]
    public function it_refuses_an_unlinked_email_match(\Closure $makeUser): void
    {
        $user = $makeUser();
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $this->signInThroughFakedSocialiteAs('google', 'google-attacker', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => $this->notLinkedMessage()]);
        $this->assertGuest('web');
        $this->assertNull(session('login.mfa_challenge'));
        $this->assertNull(session('login.mfa_setup_user_id'));
        $this->assertDatabaseMissing('social_accounts', ['provider_id' => 'google-attacker']);
        $this->assertNull($user->fresh()->provider_id);
    }

    #[Test]
    public function it_refuses_a_state_issued_to_another_session(): void
    {
        $user = $this->linkedUser();
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $this->flushSession();
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'We could not sign you in with that provider. Please try again.']);
        $this->assertGuest('web');
    }

    #[Test]
    public function it_refuses_a_blocked_ip_on_social_sign_in(): void
    {
        IpBlocklist::create([
            'ip_address' => '127.0.0.1',
            'block_type' => 'manual',
            'reason' => 'Test block',
            'blocked_at' => now(),
            'is_active' => true,
        ]);
        $user = $this->linkedUser();
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'Access denied']);
        $this->assertGuest('web');
    }

    #[Test]
    public function it_refuses_a_locked_account_on_social_sign_in(): void
    {
        $this->freezeSecond();
        $user = $this->linkedUser();
        AccountLockout::create([
            'user_id' => $user->id,
            'email' => $user->email,
            'ip_address' => '127.0.0.1',
            'lockout_type' => 'progressive',
            'attempt_count' => 5,
            'locked_at' => now(),
            'unlock_at' => now()->addMinutes(30),
            'reason' => 'Too many failed attempts',
        ]);
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors([
            'email' => 'Your account has been temporarily locked due to multiple failed login attempts. Please try again in 30 minute(s).',
        ]);
        $this->assertGuest('web');
    }

    #[Test]
    public function it_signs_in_a_user_linked_only_through_the_legacy_provider_columns(): void
    {
        $authorizeUrl = $this->authorizeUrl();
        $user = User::factory()->create(['provider' => 'google', 'provider_id' => 'google-legacy']);
        $state = $this->startSocialSignIn($authorizeUrl);
        $this->signInThroughFakedSocialiteAs('google', 'google-legacy', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect($authorizeUrl);
        $this->assertAuthenticatedAs($user, 'web');
    }

    #[Test]
    public function it_refuses_hosted_sign_in_once_the_link_row_is_deleted(): void
    {
        $user = $this->linkedUser(User::factory()->create(['provider' => 'google', 'provider_id' => 'google-user']));
        SocialAccount::where('user_id', $user->id)->firstOrFail()->delete();
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email);

        $this->get($this->callbackUrl($state));

        $this->assertGuest('web');
        $this->assertNull($user->fresh()->provider_id);
    }

    #[Test]
    public function it_refuses_a_deactivated_account_on_social_sign_in(): void
    {
        $user = $this->linkedUser(User::factory()->create(['is_active' => false]));
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'This account has been deactivated.']);
        $this->assertGuest('web');
    }

    #[Test]
    public function it_does_not_create_an_account_from_the_hosted_login(): void
    {
        $usersBefore = User::count();
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $this->signInThroughFakedSocialiteAs('google', 'google-stranger', 'stranger@example.com');

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => $this->notLinkedMessage()]);
        $this->assertGuest('web');
        $this->assertSame($usersBefore, User::count());
    }

    #[Test]
    public function it_hides_provider_errors_behind_a_generic_message(): void
    {
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $driver = Mockery::mock();
        $driver->shouldReceive('stateless', 'redirectUrl')->andReturnSelf();
        $driver->shouldReceive('user')->andThrow(new Exception('provider-secret-detail'));
        Socialite::shouldReceive('driver')->with('google')->andReturn($driver);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'We could not sign you in with that provider. Please try again.']);
        $this->assertGuest('web');
    }

    #[Test]
    public function it_resolves_a_relative_return_to_against_the_app_url(): void
    {
        $user = $this->linkedUser();
        $path = '/oauth/authorize?'.http_build_query(['client_id' => 'client-123', 'state' => 'state-123']);
        $state = $this->startSocialSignIn($path);
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $this->assertSame(rtrim(config('app.url'), '/').$path, $response->headers->get('Location'));
        $this->assertAuthenticatedAs($user, 'web');
    }

    /**
     * @return array<string, array{string|array<int, string>}>
     */
    public static function foreignReturnTos(): array
    {
        return [
            'another host' => ['https://evil.example.com/oauth/authorize?client_id=x'],
            'protocol-relative' => ['//evil.example.com/oauth/authorize'],
            'slash backslash' => ['/\\evil.example.com/oauth/authorize'],
            'double backslash' => ['\\\\evil.example.com/oauth/authorize'],
            'userinfo' => ['{origin}@evil.example.com/oauth/authorize'],
            'another port' => ['{origin}:8443/oauth/authorize'],
            'another scheme' => ['javascript://{host}/oauth/authorize'],
            'path with a suffix' => ['{origin}/oauth/authorize-evil'],
            'relative path with a suffix' => ['/oauth/authorizeX'],
            'another path' => ['/admin'],
            'not a string' => [['{origin}/oauth/authorize']],
        ];
    }

    #[Test]
    #[DataProvider('foreignReturnTos')]
    public function it_ignores_a_return_to_on_another_host(string|array $returnTo): void
    {
        $returnTo = $this->withAppOrigin($returnTo);
        $user = User::factory()->create();

        $this->withSession(['url.intended' => $returnTo])->get('/login')->assertOk()->assertDontSee('/auth/social/');
        $state = $this->startSocialSignIn($returnTo);
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email, ['email_verified' => true]);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect('/admin/login');
        Notification::assertNotified('You have no access to this panel.');
        $this->assertGuest('web');
    }

    #[Test]
    public function it_keeps_panel_social_login_unchanged(): void
    {
        $owner = $this->createUser([], 'Organization Owner');
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        $owner->unsetRelation('roles')->unsetRelation('permissions');
        $state = $this->stateFromProviderRedirect($this->get('/auth/social/google'));
        $this->signInThroughFakedSocialiteAs('google', 'google-owner', $owner->email, ['email_verified' => true]);

        $response = $this->get($this->callbackUrl($state, ['return_to' => $this->authorizeUrl()]));

        $response->assertRedirect('/admin');
        $this->assertAuthenticatedAs($owner);
        $this->assertNull(session('auth_time'));
    }

    private function linkedUser(?User $user = null): User
    {
        $user ??= User::factory()->create();
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'google', 'provider_id' => 'google-user', 'email' => $user->email]);

        return $user;
    }

    private function authorizeUrl(): string
    {
        return url('/oauth/authorize?'.http_build_query([
            'client_id' => 'client-123',
            'redirect_uri' => 'https://app.example.com/callback',
            'response_type' => 'code',
            'scope' => 'openid',
            'state' => 'state-123',
        ]));
    }

    /**
     * @param  string|array<int, string>  $returnTo
     */
    private function startSocialSignIn(string|array $returnTo): string
    {
        return $this->stateFromProviderRedirect($this->get('/auth/social/google?'.http_build_query(['return_to' => $returnTo])));
    }

    private function stateFromProviderRedirect(TestResponse $response): string
    {
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);

        return $query['state'];
    }

    /**
     * @param  array<string, string>  $extra
     */
    private function callbackUrl(string $state, array $extra = []): string
    {
        return '/auth/social/google/callback?'.http_build_query(['state' => $state, 'code' => 'provider-code', ...$extra]);
    }

    /**
     * @param  string|array<int, string>  $returnTo
     * @return string|array<int, string>
     */
    private function withAppOrigin(string|array $returnTo): string|array
    {
        $origin = rtrim(config('app.url'), '/');

        return str_replace(['{origin}', '{host}'], [$origin, (string) parse_url($origin, PHP_URL_HOST)], $returnTo);
    }

    private function notLinkedMessage(): string
    {
        return 'Sign in with your password, then connect Google under Connected accounts at '.route('account.connections').'.';
    }
}
