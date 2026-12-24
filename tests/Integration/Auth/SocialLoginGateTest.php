<?php

namespace Tests\Integration\Auth;

use App\Models\AccountLockout;
use App\Models\IpBlocklist;
use App\Models\SocialAccount;
use App\Models\User;
use App\Services\Auth\WebSignIn;
use Filament\Notifications\Notification;
use Illuminate\Support\Facades\Config;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\PermissionRegistrar;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class SocialLoginGateTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    private const PANEL_FAILURE = 'We could not sign you in with that provider. Please try again.';

    private const LOCKED = 'Your account has been temporarily locked due to multiple failed login attempts. Please try again in 30 minute(s).';

    protected function setUp(): void
    {
        parent::setUp();

        foreach (['google', 'github'] as $provider) {
            Config::set("services.{$provider}", ['client_id' => "{$provider}-client", 'client_secret' => 'secret', 'redirect' => 'http://localhost/callback']);
        }
    }

    #[Test]
    public function it_refuses_an_api_social_callback_without_state(): void
    {
        $this->signInThroughFakedSocialiteAs('github', 'github-newcomer', 'newcomer@example.com');

        $response = $this->getJson('/api/v1/auth/social/github/callback');

        $this->assertInvalidState($response);
    }

    #[Test]
    public function it_refuses_an_api_social_callback_with_a_reused_state(): void
    {
        $state = $this->issueSocialState('github', termsAccepted: true);
        $this->signInThroughFakedSocialiteAs('github', 'github-newcomer', 'newcomer@example.com');
        $this->getJson('/api/v1/auth/social/github/callback?state='.$state)->assertOk();
        $usersBefore = User::count();

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$state);

        $response->assertStatus(400)->assertJsonPath('error', 'invalid_state')->assertJsonMissingPath('data.access_token');
        $this->assertSame($usersBefore, User::count());
        $this->assertDatabaseCount('social_accounts', 1);
        $this->assertDatabaseCount('oauth_access_tokens', 1);
    }

    #[Test]
    public function it_refuses_an_api_social_callback_with_a_state_for_another_provider(): void
    {
        $state = $this->issueSocialState('google');
        $this->signInThroughFakedSocialiteAs('github', 'github-newcomer', 'newcomer@example.com');

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$state);

        $this->assertInvalidState($response);
    }

    #[Test]
    public function it_refuses_a_panel_social_callback_without_state(): void
    {
        $owner = $this->panelOwner();
        $this->signInThroughFakedSocialiteAs('google', 'google-owner', $owner->email, ['email_verified' => true]);

        $response = $this->get('/auth/social/google/callback');

        $this->assertPanelRefusal($response, self::PANEL_FAILURE, $owner);
    }

    #[Test]
    public function it_refuses_a_panel_state_from_another_session(): void
    {
        $owner = $this->panelOwner();
        $state = $this->issueSocialState('google');
        $this->flushSession();
        $this->signInThroughFakedSocialiteAs('google', 'google-owner', $owner->email, ['email_verified' => true]);

        $response = $this->get('/auth/social/google/callback?state='.$state);

        $this->assertPanelRefusal($response, self::PANEL_FAILURE, $owner);
    }

    #[Test]
    public function it_refuses_an_api_social_callback_from_a_blocked_ip(): void
    {
        IpBlocklist::create([
            'ip_address' => '127.0.0.1',
            'block_type' => 'manual',
            'reason' => 'Test block',
            'blocked_at' => now(),
            'is_active' => true,
        ]);
        $usersBefore = User::count();
        $state = $this->issueSocialState('github');
        $this->signInThroughFakedSocialiteAs('github', 'github-newcomer', 'newcomer@example.com');

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$state);

        $response->assertForbidden()
            ->assertJsonPath('error', 'ip_blocked')
            ->assertJsonPath('message', 'Access denied')
            ->assertJsonMissingPath('data.access_token');
        $this->assertSame($usersBefore, User::count());
        $this->assertDatabaseCount('social_accounts', 0);
        $this->assertDatabaseCount('oauth_access_tokens', 0);
    }

    #[Test]
    public function it_refuses_a_locked_account_on_the_panel_social_path(): void
    {
        $this->freezeSecond();
        $owner = $this->panelOwner();
        $this->lockAccount($owner);
        $state = $this->issueSocialState('google');
        $this->signInThroughFakedSocialiteAs('google', 'google-owner', $owner->email, ['email_verified' => true]);

        $response = $this->get('/auth/social/google/callback?state='.$state);

        $this->assertPanelRefusal($response, self::LOCKED, $owner);
    }

    #[Test]
    public function it_refuses_a_locked_account_whose_provider_email_differs_on_the_api(): void
    {
        $this->freezeSecond();
        $user = User::factory()->create();
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'github', 'provider_id' => 'github-linked', 'email' => 'other@example.com']);
        $this->lockAccount($user);
        $state = $this->issueSocialState('github');
        $this->signInThroughFakedSocialiteAs('github', 'github-linked', 'other@example.com');

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$state);

        $response->assertForbidden()
            ->assertJsonPath('error', 'account_locked')
            ->assertJsonMissingPath('data.access_token');
        $this->assertDatabaseMissing('users', ['email' => 'other@example.com']);
        $this->assertDatabaseCount('social_accounts', 1);
        $this->assertDatabaseCount('oauth_access_tokens', 0);
        $this->assertNull($user->fresh()->provider_id);
    }

    #[Test]
    public function it_refuses_a_locked_account_whose_provider_email_differs_on_the_panel(): void
    {
        $this->freezeSecond();
        $owner = $this->panelOwner();
        SocialAccount::create(['user_id' => $owner->id, 'provider' => 'google', 'provider_id' => 'google-linked', 'email' => 'other@example.com']);
        $this->lockAccount($owner);
        $state = $this->issueSocialState('google');
        $this->signInThroughFakedSocialiteAs('google', 'google-linked', 'other@example.com', ['email_verified' => true]);

        $response = $this->get('/auth/social/google/callback?state='.$state);

        $response->assertRedirect('/admin/login');
        Notification::assertNotified(self::LOCKED);
        $this->assertGuest();
        $this->assertDatabaseCount('social_accounts', 1);
        $this->assertDatabaseMissing('users', ['email' => 'other@example.com']);
        $this->assertNull($owner->fresh()->provider_id);
    }

    #[Test]
    public function it_refuses_a_deactivated_user_on_the_panel_social_path(): void
    {
        $owner = $this->panelOwner(['is_active' => false]);
        $state = $this->issueSocialState('google');
        $this->signInThroughFakedSocialiteAs('google', 'google-owner', $owner->email, ['email_verified' => true]);

        $response = $this->get('/auth/social/google/callback?state='.$state);

        $this->assertPanelRefusal($response, WebSignIn::DEACTIVATED_MESSAGE, $owner);
    }

    #[Test]
    public function it_refuses_a_deactivated_linked_user_on_the_api_social_callback(): void
    {
        $user = User::factory()->create(['is_active' => false, 'name' => 'Original Name', 'avatar' => 'https://example.com/original.png']);
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'github', 'provider_id' => 'github-linked', 'email' => $user->email]);
        $state = $this->issueSocialState('github');
        $this->signInThroughFakedSocialiteAs('github', 'github-linked', $user->email);

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$state);

        $response->assertForbidden()->assertExactJson([
            'message' => 'Account is inactive',
            'error' => 'account_inactive',
            'error_description' => 'This account has been deactivated.',
        ]);
        $this->assertDatabaseCount('oauth_access_tokens', 0);
        $this->assertDatabaseCount('social_accounts', 1);
        $this->assertSame('Original Name', $user->fresh()->name);
        $this->assertSame('https://example.com/original.png', $user->fresh()->avatar);
    }

    #[Test]
    public function it_refuses_a_deactivated_linked_user_with_mfa_on_the_api_social_callback(): void
    {
        $user = User::factory()->create(['is_active' => false, 'mfa_methods' => ['totp']]);
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'github', 'provider_id' => 'github-linked', 'email' => $user->email]);
        $state = $this->issueSocialState('github');
        $this->signInThroughFakedSocialiteAs('github', 'github-linked', $user->email);

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$state);

        $response->assertForbidden()
            ->assertJsonPath('error', 'account_inactive')
            ->assertJsonMissingPath('challenge_token')
            ->assertJsonMissingPath('setup_token');
        $this->assertDatabaseCount('oauth_access_tokens', 0);
    }

    #[Test]
    public function it_regenerates_the_session_on_panel_social_sign_in(): void
    {
        $owner = $this->panelOwner();
        $state = $this->issueSocialState('google');
        $this->startSession();
        $sessionId = session()->getId();
        $csrfToken = session()->token();
        $this->signInThroughFakedSocialiteAs('google', 'google-owner', $owner->email, ['email_verified' => true]);

        $response = $this->withCookie(config('session.cookie'), $sessionId)->get('/auth/social/google/callback?state='.$state);

        $response->assertRedirect('/admin');
        $this->assertAuthenticatedAs($owner);
        $this->assertNotSame($sessionId, session()->getId());
        $this->assertNotSame($csrfToken, session()->token());
    }

    #[Test]
    public function hosted_social_login_is_on_by_default(): void
    {
        $this->assertTrue(config('services.hosted_social_login'));
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    private function panelOwner(array $attributes = []): User
    {
        $owner = $this->createUser($attributes, 'Organization Owner', 'web');
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        $owner->unsetRelation('roles')->unsetRelation('permissions');

        return $owner;
    }

    private function lockAccount(User $user): void
    {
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
    }

    private function assertInvalidState(TestResponse $response): void
    {
        $response->assertStatus(400)
            ->assertJsonPath('success', false)
            ->assertJsonPath('error', 'invalid_state')
            ->assertJsonMissingPath('data.access_token');
        $this->assertDatabaseMissing('users', ['email' => 'newcomer@example.com']);
        $this->assertDatabaseCount('social_accounts', 0);
        $this->assertDatabaseCount('oauth_access_tokens', 0);
    }

    private function assertPanelRefusal(TestResponse $response, string $message, User $owner): void
    {
        $response->assertRedirect('/admin/login');
        Notification::assertNotified($message);
        $this->assertGuest();
        $this->assertDatabaseCount('social_accounts', 0);
        $this->assertNull($owner->fresh()->provider_id);
    }
}
