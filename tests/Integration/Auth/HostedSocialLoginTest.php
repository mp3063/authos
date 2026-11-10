<?php

namespace Tests\Integration\Auth;

use App\Models\Organization;
use App\Models\User;
use App\Services\SocialAuthService;
use Exception;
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
        $user = User::factory()->create();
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
        $this->assertAuthenticationLogged(['user_id' => $user->id, 'event' => 'login_success']);
        $this->assertDatabaseHas('social_accounts', ['user_id' => $user->id, 'provider' => 'google', 'provider_id' => 'google-user']);
    }

    #[Test]
    public function it_challenges_mfa_after_social_sign_in(): void
    {
        $user = User::factory()->withMfa()->create();
        $authorizeUrl = $this->authorizeUrl();
        $state = $this->startSocialSignIn($authorizeUrl);
        $this->signInThroughFakedSocialiteAs('google', 'google-mfa-user', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login.mfa'));
        $this->assertGuest('web');
        $this->assertDatabaseMissing('social_accounts', ['user_id' => $user->id]);
        $this->post('/login/mfa', ['code' => $this->totpCodeFor($user)])->assertRedirect($authorizeUrl);
        $this->assertAuthenticatedAs($user, 'web');
    }

    #[Test]
    public function it_sends_a_linked_social_user_who_must_enrol_to_mfa_setup(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = User::factory()->forOrganization($organization)->create(['provider' => 'google', 'provider_id' => 'google-linked']);
        $authorizeUrl = $this->authorizeUrl();
        $state = $this->startSocialSignIn($authorizeUrl);
        $this->signInThroughFakedSocialiteAs('google', 'google-linked', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('mfa.setup'));
        $this->assertSame($user->id, session('login.mfa_setup_user_id'));
        $this->assertSame($authorizeUrl, session('url.intended'));
        $this->assertGuest('web');
    }

    #[Test]
    public function it_refuses_an_unlinked_social_user_who_must_enrol(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = User::factory()->forOrganization($organization)->create();
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $this->signInThroughFakedSocialiteAs('google', 'google-attacker', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'Sign in with your email and password to set up multi-factor authentication before using social sign-in.']);
        $this->assertNull(session('login.mfa_setup_user_id'));
        $this->assertGuest('web');
        $this->assertDatabaseMissing('social_accounts', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_refuses_a_deactivated_account_on_social_sign_in(): void
    {
        $user = User::factory()->create(['is_active' => false]);
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $this->signInThroughFakedSocialiteAs('google', 'google-inactive', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'This account has been deactivated.']);
        $this->assertGuest('web');
        $this->assertDatabaseMissing('social_accounts', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_does_not_create_an_account_from_the_hosted_login(): void
    {
        $usersBefore = User::count();
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $this->signInThroughFakedSocialiteAs('google', 'google-stranger', 'stranger@example.com');

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'We could not sign you in with that provider. Please try again.']);
        $this->assertGuest('web');
        $this->assertSame($usersBefore, User::count());
    }

    #[Test]
    public function it_hides_provider_errors_behind_a_generic_message(): void
    {
        $state = $this->startSocialSignIn($this->authorizeUrl());
        $driver = Mockery::mock();
        $driver->shouldReceive('stateless')->andReturnSelf();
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
        $user = User::factory()->create();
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
        $this->signInThroughFakedSocialiteAs('google', 'google-user', $user->email);

        $response = $this->get($this->callbackUrl($state));

        $response->assertRedirect('/admin/login?error=insufficient_privileges');
        $this->assertGuest('web');
    }

    #[Test]
    public function it_keeps_panel_social_login_unchanged(): void
    {
        $owner = $this->createUser([], 'Organization Owner', 'web');
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        $owner->unsetRelation('roles')->unsetRelation('permissions');
        $state = $this->stateFromProviderRedirect($this->get('/auth/social/google'));
        $this->signInThroughFakedSocialiteAs('google', 'google-owner', $owner->email);

        $response = $this->get($this->callbackUrl($state, ['return_to' => $this->authorizeUrl()]));

        $response->assertRedirect('/admin');
        $this->assertAuthenticatedAs($owner);
        $this->assertNull(session('auth_time'));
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
}
