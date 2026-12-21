<?php

namespace Tests\Integration\Auth;

use App\Models\AccountLockout;
use App\Models\LdapConfiguration;
use App\Models\Organization;
use App\Models\SocialAccount;
use App\Models\User;
use App\Notifications\SocialAccountLinkedNotification;
use App\Notifications\SocialAccountUnlinkedNotification;
use App\Services\Auth\SocialAccountUnlinker;
use App\Services\LdapAuthService;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class SocialAccountConnectionsTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    protected function setUp(): void
    {
        parent::setUp();

        foreach (['google', 'github'] as $provider) {
            Config::set("services.{$provider}", ['client_id' => "{$provider}-client", 'client_secret' => 'secret', 'redirect' => "http://localhost/auth/social/{$provider}/callback"]);
        }
    }

    #[Test]
    public function it_sends_a_guest_to_sign_in(): void
    {
        $this->get('/account/connections')->assertRedirect(route('login'));
    }

    #[Test]
    public function it_lists_connected_and_available_providers(): void
    {
        $user = User::factory()->create();
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'google', 'provider_id' => 'google-1', 'email' => $user->email]);

        $this->actingAs($user, 'web')->get('/account/connections')
            ->assertOk()
            ->assertSeeInOrder(['Google', 'Disconnect'])
            ->assertSeeInOrder(['GitHub', 'Connect']);
    }

    #[Test]
    public function it_links_a_provider_to_the_signed_in_user(): void
    {
        $user = User::factory()->create();
        $state = $this->beginLink($user, 'github');
        $this->signInThroughFakedSocialiteAs('github', 'github-42', 'someone-else@example.com');

        $this->get('/auth/social/github/callback?state='.$state)
            ->assertRedirect('/account/connections')
            ->assertSessionHas('status', 'GitHub is now connected.');

        $this->assertDatabaseHas('social_accounts', ['user_id' => $user->id, 'provider' => 'github', 'provider_id' => 'github-42']);
        $this->assertAuthenticatedAs($user, 'web');
    }

    #[Test]
    public function it_refuses_to_link_an_identity_owned_by_another_user(): void
    {
        $owner = User::factory()->create();
        SocialAccount::create(['user_id' => $owner->id, 'provider' => 'github', 'provider_id' => 'github-42', 'email' => $owner->email]);
        $user = User::factory()->create();
        $state = $this->beginLink($user, 'github');
        $this->signInThroughFakedSocialiteAs('github', 'github-42', $owner->email);

        $this->get('/auth/social/github/callback?state='.$state)
            ->assertRedirect('/account/connections')
            ->assertSessionHasErrors(['provider' => 'This GitHub account is already connected to another user.']);

        $this->assertDatabaseMissing('social_accounts', ['user_id' => $user->id, 'provider' => 'github']);
        $this->assertAuthenticatedAs($user, 'web');
    }

    #[Test]
    public function it_refuses_a_link_state_from_another_session(): void
    {
        $user = User::factory()->create();
        $state = $this->beginLink($user, 'github');
        $this->flushSession();
        $this->signInThroughFakedSocialiteAs('github', 'github-42', 'someone-else@example.com');

        $this->actingAs($user, 'web')->get('/auth/social/github/callback?state='.$state)->assertRedirect('/account/connections');

        $this->assertDatabaseMissing('social_accounts', ['user_id' => $user->id, 'provider' => 'github']);
    }

    #[Test]
    public function it_disconnects_a_provider(): void
    {
        $user = User::factory()->create();
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'google', 'provider_id' => 'google-1', 'email' => $user->email]);

        $this->actingAs($user, 'web')->withSession(['auth.password_confirmed_at' => time()])->delete('/account/connections/google')
            ->assertRedirect('/account/connections')
            ->assertSessionHas('status', 'Google is no longer connected.');

        $this->assertDatabaseMissing('social_accounts', ['user_id' => $user->id, 'provider' => 'google']);
    }

    #[Test]
    public function it_links_to_the_page_from_the_panel_user_menu(): void
    {
        $owner = $this->createUser([], 'Organization Owner', 'web');

        $this->actingAs($owner, 'web')->get('/admin')
            ->assertOk()
            ->assertSee('Connected accounts')
            ->assertSee(route('account.connections'), false);
    }

    #[Test]
    public function it_asks_for_the_password_before_connecting_or_disconnecting(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user, 'web')->post('/account/connections/github')->assertRedirect(route('password.confirm'));
        $this->actingAs($user, 'web')->delete('/account/connections/github')->assertRedirect(route('password.confirm'));
    }

    #[Test]
    public function it_returns_to_the_connections_page_after_the_password_is_confirmed(): void
    {
        $user = User::factory()->create(['password' => Hash::make('secret-password')]);
        $this->actingAs($user, 'web')->from('/account/connections')->post('/account/connections/github');

        $this->post(route('password.confirm.store'), ['password' => 'secret-password'])
            ->assertRedirect(route('account.connections'));
        $this->assertIsInt(session('auth.password_confirmed_at'));
    }

    #[Test]
    public function it_refuses_a_wrong_password_confirmation(): void
    {
        $user = User::factory()->create(['password' => Hash::make('secret-password')]);

        $this->actingAs($user, 'web')->from(route('password.confirm'))->post(route('password.confirm.store'), ['password' => 'wrong'])
            ->assertRedirect(route('password.confirm'))
            ->assertSessionHasErrors('password');
        $this->assertNull(session('auth.password_confirmed_at'));
        $this->assertDatabaseHas('failed_login_attempts', ['email' => $user->email]);
    }

    #[Test]
    public function it_limits_password_confirmation_per_user(): void
    {
        $user = User::factory()->create(['password' => Hash::make('secret-password')]);

        for ($attempt = 0; $attempt < 5; $attempt++) {
            $this->actingAs($user, 'web')->from(route('password.confirm'))->post(route('password.confirm.store'), ['password' => 'wrong-'.$attempt]);
        }

        $this->actingAs($user, 'web')->from(route('password.confirm'))->post(route('password.confirm.store'), ['password' => 'secret-password'])
            ->assertRedirect(route('password.confirm'));
        $this->assertStringStartsWith('Too many attempts', session('errors')->first('password'));
        $this->assertNull(session('auth.password_confirmed_at'));
    }

    #[Test]
    public function it_refuses_password_confirmation_for_a_locked_account(): void
    {
        $user = User::factory()->create(['password' => Hash::make('secret-password')]);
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

        $this->actingAs($user, 'web')->from(route('password.confirm'))->post(route('password.confirm.store'), ['password' => 'secret-password'])
            ->assertSessionHasErrors('password');
        $this->assertNull(session('auth.password_confirmed_at'));
    }

    #[Test]
    public function it_confirms_an_ldap_user_with_the_directory_password(): void
    {
        $config = LdapConfiguration::factory()->create(['organization_id' => Organization::factory()->create()->id, 'is_active' => true]);
        $user = User::factory()->create(['organization_id' => $config->organization_id, 'ldap_configuration_id' => $config->id]);
        $this->mock(LdapAuthService::class)->shouldReceive('authenticateUser')->once()->andReturn($user);

        $this->actingAs($user, 'web')->post(route('password.confirm.store'), ['password' => 'directory-password'])
            ->assertRedirect(route('account.connections'));

        $this->assertIsInt(session('auth.password_confirmed_at'));
    }

    #[Test]
    public function it_asks_a_user_without_a_password_to_set_one_first(): void
    {
        $user = User::factory()->create(['password' => null]);

        $this->actingAs($user, 'web')->from(route('password.confirm'))->post(route('password.confirm.store'), ['password' => 'anything'])
            ->assertSessionHasErrors(['password' => 'Set a password for your account before changing how you sign in.']);

        $this->assertDatabaseMissing('failed_login_attempts', ['email' => $user->email]);
    }

    #[Test]
    public function api_link_endpoint_is_retired(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user, 'api')->postJson('/api/v1/auth/social/link', ['provider' => 'github', 'provider_code' => 'code'])
            ->assertStatus(410)
            ->assertJson(['error' => 'endpoint_retired']);
    }

    private function beginLink(User $user, string $provider): string
    {
        $response = $this->actingAs($user, 'web')->withSession(['auth.password_confirmed_at' => time()])->post("/account/connections/{$provider}");
        $response->assertRedirect();
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertIsString($query['state'] ?? null);

        return $query['state'];
    }

    #[Test]
    public function it_notifies_the_user_when_a_provider_is_connected(): void
    {
        Notification::fake();
        $user = User::factory()->create();
        $state = $this->beginLink($user, 'github');
        $this->signInThroughFakedSocialiteAs('github', 'github-42', 'someone-else@example.com');

        $this->get('/auth/social/github/callback?state='.$state)->assertRedirect('/account/connections');

        Notification::assertSentTo($user, SocialAccountLinkedNotification::class, function (SocialAccountLinkedNotification $notification) use ($user): bool {
            $mail = $notification->toMail($user);

            return $notification->via($user) === ['mail'] && str_contains($mail->subject, 'GitHub') && $mail->actionUrl === route('account.connections');
        });
    }

    #[Test]
    public function it_notifies_the_user_when_a_provider_is_disconnected(): void
    {
        Notification::fake();
        $user = User::factory()->create();
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'github', 'provider_id' => 'github-42', 'email' => $user->email]);

        app(SocialAccountUnlinker::class)->unlink($user, 'github');

        Notification::assertSentTo($user, SocialAccountUnlinkedNotification::class, fn (SocialAccountUnlinkedNotification $notification): bool => str_contains($notification->toMail($user)->subject, 'GitHub'));
    }

    #[Test]
    public function it_sends_nothing_when_disconnect_finds_no_link(): void
    {
        Notification::fake();

        $this->assertFalse(app(SocialAccountUnlinker::class)->unlink(User::factory()->create(), 'github'));

        Notification::assertNothingSent();
    }
}
