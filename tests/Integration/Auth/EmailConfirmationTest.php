<?php

namespace Tests\Integration\Auth;

use App\Filament\Pages\Auth\Login;
use App\Filament\Pages\Auth\Register;
use App\Filament\Pages\Auth\ResetPassword;
use App\Filament\Resources\UserResource\Pages\ListUsers;
use App\Mail\MfaSetupConfirmation;
use App\Mail\WelcomeEmail;
use App\Models\Application;
use App\Models\Invitation;
use App\Models\LdapConfiguration;
use App\Models\Organization;
use App\Models\SocialAccount;
use App\Models\User;
use App\Models\Webhook;
use App\Models\WebhookDelivery;
use App\Notifications\EmailConfirmationNotification;
use App\Notifications\NewDeviceLoginAlert;
use App\Notifications\PasswordChangedNotification;
use App\Notifications\PasswordResetNotification;
use App\Notifications\SocialAccountLinkedNotification;
use App\Notifications\SocialAccountUnlinkedNotification;
use App\Services\Auth\EmailConfirmation;
use App\Services\LdapAuthService;
use Filament\Notifications\Notification as PanelNotification;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class EmailConfirmationTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    private const string EMAIL = 'new-member@example.com';

    private const string PASSWORD = 'Str0ng!Passw0rd#2026';

    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        Notification::fake();
        Mail::fake();
        config([
            'services.hosted_social_login' => true,
            'services.google' => ['client_id' => 'id', 'client_secret' => 'secret', 'redirect' => url('/auth/social/google/callback')],
        ]);
        $this->organization = Organization::factory()->openToSignUp()->create(['slug' => 'alaska']);
    }

    #[Test]
    public function registering_through_an_open_link_gives_no_token(): void
    {
        $response = $this->registerInTheApi()
            ->assertCreated()
            ->assertJsonPath('email_confirmation_required', true)
            ->assertJsonPath('user.email', self::EMAIL)
            ->assertJsonPath('user.email_verified_at', null)
            ->assertJsonMissingPath('token')
            ->assertJsonMissingPath('user.must_confirm_email');

        $this->assertNotSame('', $response->json('message'));
        $this->assertSame(0, $this->member()->tokens()->count());
        Notification::assertSentToTimes($this->member(), EmailConfirmationNotification::class, 1);
        Mail::assertNothingOutgoing();
    }

    #[Test]
    public function registering_without_an_organization_asks_for_the_confirmation_as_well(): void
    {
        $this->registerInTheApi(['organization_slug' => null])->assertCreated()->assertJsonMissingPath('token');

        $this->signInThroughTheApi($this->member())->assertForbidden()->assertJsonPath('error', 'email_confirmation_required');
    }

    #[Test]
    #[TestWith([false])]
    #[TestWith([true])]
    public function registering_in_the_panel_leaves_no_session(bool $roleOpensThePanel): void
    {
        if ($roleOpensThePanel) {
            $this->letTheDefaultRoleIntoThePanel();
        }

        Livewire::withQueryParams(['organization' => 'alaska'])->test(Register::class)
            ->fillForm(['name' => 'New Member', 'email' => self::EMAIL, 'password' => self::PASSWORD, 'passwordConfirmation' => self::PASSWORD, 'terms_accepted' => true])
            ->call('register')
            ->assertHasNoErrors()
            ->assertNotified('Confirm your email')
            ->assertRedirect(route('filament.admin.auth.login'));

        $this->assertGuest();
        Notification::assertSentToTimes($this->member(), EmailConfirmationNotification::class, 1);
    }

    #[Test]
    #[DataProvider('waysToSignIn')]
    public function a_member_who_has_not_confirmed_cannot_sign_in(string $way): void
    {
        $this->letTheDefaultRoleIntoThePanel();
        $member = $this->registeredMember();

        match ($way) {
            'api' => $this->assertRefusedByTheApi($this->signInThroughTheApi($member)),
            'password grant' => $this->requestPasswordGrant($member)->assertClientError()->assertJsonMissingPath('access_token'),
            'hosted' => $this->assertRefusedOnThePage($this->signInOnThePage($member)),
            'panel' => $this->signInOnThePanel($member)->assertHasErrors(['data.email' => EmailConfirmation::MESSAGE]),
            'directory password' => $this->assertRefusedByTheApi($this->signInWithTheDirectory($member)),
            'provider in the api' => $this->assertRefusedByTheApi($this->signInWithGoogle($member, '/api/v1/auth/social/google/callback', $this->issueSocialState('google'))),
            'provider in the panel' => $this->assertRefusedByThePanel($this->signInWithGoogle($member, '/auth/social/google/callback', $this->issueSocialState('google'))),
            'provider on the page' => $this->assertRefusedOnThePage($this->signInWithGoogle($member, '/auth/social/google/callback', $this->startOnThePage())),
        };

        $this->assertGuest('web');
        $this->assertSame(0, $member->tokens()->count());
        $this->assertNull($member->fresh()->email_verified_at);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function waysToSignIn(): array
    {
        return [
            'api' => ['api'],
            'password grant' => ['password grant'],
            'hosted' => ['hosted'],
            'panel' => ['panel'],
            'directory password' => ['directory password'],
            'provider in the api' => ['provider in the api'],
            'provider in the panel' => ['provider in the panel'],
            'provider on the page' => ['provider on the page'],
        ];
    }

    #[Test]
    public function a_code_does_not_replace_the_confirmation(): void
    {
        $user = User::factory()->withMfa()->create(['email' => self::EMAIL]);
        $challenge = $this->postJson('/api/v1/auth/login', ['email' => self::EMAIL, 'password' => 'password'])->assertStatus(202)->json('challenge_token');
        $this->post('/login', ['email' => self::EMAIL, 'password' => 'password'])->assertRedirect(route('login.mfa'));
        DB::table('users')->where('id', $user->id)->update(['must_confirm_email' => true, 'email_verified_at' => null]);

        $this->assertRefusedByTheApi($this->postJson('/api/v1/auth/mfa/verify', ['challenge_token' => $challenge, 'totp_code' => $this->totpCodeFor($user)]));
        $this->travel(1)->minutes();
        $this->assertRefusedOnThePage($this->post('/login/mfa', ['code' => $this->totpCodeFor($user)]));

        $this->assertGuest('web');
        $this->assertSame(0, $user->tokens()->count());
    }

    #[Test]
    #[TestWith(['invited'])]
    #[TestWith(['changed the own email'])]
    #[TestWith(['created in the panel without a date'])]
    public function everybody_else_signs_in_without_a_confirmation(string $case): void
    {
        $this->letTheDefaultRoleIntoThePanel();
        $member = match ($case) {
            'invited' => $this->invitedMember(),
            'changed the own email' => $this->memberWhoChangedTheEmail(),
            default => $this->createUser(['email' => self::EMAIL, 'password' => self::PASSWORD, 'email_verified_at' => null, 'organization_id' => $this->organization->id], 'Organization Owner'),
        };
        $this->assertSame($case === 'invited', $member->email_verified_at !== null);

        $this->signInThroughTheApi($member)->assertOk()->assertJsonStructure(['access_token']);
        $this->requestPasswordGrant($member)->assertOk();
        $this->app['auth']->forgetGuards();
        $this->signInOnThePage($member)->assertSessionHasNoErrors();
        $this->assertAuthenticatedAs($member, 'web');
        $this->post('/logout');
        $this->signInOnThePanel($member)->assertHasNoErrors();
        $this->assertAuthenticatedAs($member, 'web');
        Notification::assertNotSentTo($member, EmailConfirmationNotification::class);
    }

    #[Test]
    public function the_link_from_the_mail_and_the_password_confirm_the_email(): void
    {
        $member = $this->registeredMember();
        $link = $this->linkSentTo($member);

        $this->get($link)->assertOk()->assertSee('Confirm your email')->assertSee(self::EMAIL);
        $this->assertNull($member->fresh()->email_verified_at);

        $this->post($link, ['password' => 'something else'])->assertSessionHasErrors('password');
        $this->assertNull($member->fresh()->email_verified_at);

        $this->post($link, ['password' => self::PASSWORD])->assertRedirect(route('login'));
        $this->assertNotNull($member->fresh()->email_verified_at);
        $this->assertGuest('web');
        $this->get('/login')->assertSee(EmailConfirmation::CONFIRMED_MESSAGE);

        $this->signInThroughTheApi($member)->assertOk();
    }

    #[Test]
    public function a_link_used_again_leads_to_the_sign_in(): void
    {
        $member = $this->registeredMember();
        $link = $this->linkSentTo($member);
        $this->post($link, ['password' => self::PASSWORD])->assertRedirect(route('login'));

        $this->get($link)->assertRedirect(route('login'));
        $this->post($link, ['password' => 'something else'])->assertRedirect(route('login'));
    }

    #[Test]
    #[TestWith(['expired'])]
    #[TestWith(['email changed'])]
    #[TestWith(['other user'])]
    #[TestWith(['no signature'])]
    #[TestWith(['deleted'])]
    public function a_link_that_does_not_fit_confirms_nothing(string $case): void
    {
        $member = $this->registeredMember();
        $other = User::factory()->unverified()->create(['password' => self::PASSWORD]);
        $link = $this->linkSentTo($member);
        match ($case) {
            'expired' => $this->travel(1441)->minutes(),
            'email changed' => $member->update(['email' => 'corrected@example.com']),
            'other user' => $link = str_replace("/{$member->id}/", "/{$other->id}/", $link),
            'no signature' => $link = strtok($link, '?'),
            'deleted' => $member->delete(),
        };

        $this->get($link)->assertRedirect(route('login'))->assertSessionHasErrors(['email' => EmailConfirmation::INVALID_LINK_MESSAGE]);
        $this->post($link, ['password' => self::PASSWORD])->assertRedirect(route('login'))->assertSessionHasErrors('email');

        $this->assertNull($member->fresh()?->email_verified_at);
        $this->assertNull($other->fresh()->email_verified_at);
    }

    #[Test]
    public function the_password_cannot_be_guessed_on_the_confirmation_page(): void
    {
        $link = $this->linkSentTo($this->registeredMember());

        foreach (range(1, 5) as $attempt) {
            $this->post($link, ['password' => "guess {$attempt}"]);
        }

        $this->post($link, ['password' => self::PASSWORD])->assertSessionHasErrors('password');
        $this->assertNull($this->member()->email_verified_at);
    }

    #[Test]
    public function a_stranger_cannot_use_up_the_attempts_of_a_member(): void
    {
        $member = $this->registeredMember();
        $link = $this->linkSentTo($member);
        foreach (range(1, 6) as $attempt) {
            $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.9'])->post(route('email.confirm.store', ['user' => $member->id, 'hash' => 'guess']), ['password' => 'x']);
        }

        $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.7'])->post($link, ['password' => self::PASSWORD])->assertSessionHasNoErrors();

        $this->assertNotNull($member->fresh()->email_verified_at);
    }

    #[Test]
    public function the_link_in_the_mail_leads_to_this_application_whatever_host_the_request_names(): void
    {
        $member = $this->registeredMember();
        config(['app.url' => 'https://auth.example.com']);
        Route::get('/link-probe', fn () => EmailConfirmation::link($member));

        $link = $this->get('http://evil.example/link-probe', ['X-Forwarded-Host' => 'evil.example'])->getContent();

        $this->assertStringStartsWith("https://auth.example.com/email/confirm/{$member->id}/", $link);
    }

    #[Test]
    public function a_refused_sign_in_sends_the_mail_again_at_most_once_in_five_minutes(): void
    {
        $member = $this->registeredMember();
        $this->signInThroughTheApi($member);
        Notification::assertSentToTimes($member, EmailConfirmationNotification::class, 1);

        $this->travel(301)->seconds();
        $this->postJson('/api/v1/auth/login', ['email' => self::EMAIL, 'password' => 'wrong'])->assertUnauthorized();
        Notification::assertSentToTimes($member, EmailConfirmationNotification::class, 1);

        $this->signInThroughTheApi($member);
        $this->signInOnThePage($member);
        Notification::assertSentToTimes($member, EmailConfirmationNotification::class, 2);
    }

    #[Test]
    public function a_corrected_email_gets_a_mail_of_its_own_at_once(): void
    {
        $member = $this->registeredMember();
        $member->update(['email' => 'corrected@example.com']);

        $this->signInThroughTheApi($member)->assertForbidden();

        Notification::assertSentToTimes($member, EmailConfirmationNotification::class, 2);
    }

    #[Test]
    public function a_refusal_does_not_count_as_a_failed_password(): void
    {
        $this->assertRefusedByTheApi($this->signInThroughTheApi($this->registeredMember()));

        $this->assertDatabaseCount('failed_login_attempts', 0);
        $this->assertDatabaseHas('authentication_logs', ['user_id' => $this->member()->id, 'event' => 'email_confirmation_required', 'success' => false]);
    }

    #[Test]
    public function a_deactivated_member_hears_that_and_gets_no_mail(): void
    {
        $member = $this->registeredMember();
        $member->update(['is_active' => false]);
        $this->travel(10)->minutes();

        $this->signInThroughTheApi($member)->assertForbidden()->assertJsonPath('error', 'account_inactive');

        Notification::assertSentToTimes($member, EmailConfirmationNotification::class, 1);
    }

    #[Test]
    #[TestWith([false])]
    #[TestWith([true])]
    public function resetting_the_password_replaces_the_confirmation(bool $inThePanel): void
    {
        $this->letTheDefaultRoleIntoThePanel();
        $member = $this->registeredMember();
        $this->postJson('/api/v1/auth/password/email', ['email' => self::EMAIL])->assertOk();
        $token = Notification::sent($member, PasswordResetNotification::class)->sole()->token;
        $password = 'Brand-New-Passw0rd!7';

        $inThePanel
            ? Livewire::withQueryParams(['token' => $token, 'email' => self::EMAIL])->test(ResetPassword::class)
                ->fillForm(['password' => $password, 'passwordConfirmation' => $password])->call('resetPassword')->assertHasNoErrors()
            : $this->postJson('/api/v1/auth/password/reset', ['email' => self::EMAIL, 'token' => $token, 'password' => $password, 'password_confirmation' => $password])->assertOk();

        $this->assertNotNull($member->fresh()->email_verified_at);
        $this->app['auth']->forgetGuards();
        $this->postJson('/api/v1/auth/login', ['email' => self::EMAIL, 'password' => $password])->assertOk();
    }

    #[Test]
    public function an_administrator_can_confirm_the_email_in_the_panel(): void
    {
        $member = $this->registeredMember();
        $this->actingAs($this->createSuperAdmin());

        Livewire::test(ListUsers::class)->callTableAction('force_verify_email', $member);

        $this->app['auth']->forgetGuards();
        $this->signInThroughTheApi($member)->assertOk();
    }

    #[Test]
    public function mfa_is_set_up_after_the_confirmation(): void
    {
        $this->organization->update(['settings' => [...$this->organization->settings, 'require_mfa' => true]]);

        $this->registerInTheApi()->assertCreated()->assertJsonPath('email_confirmation_required', true)->assertJsonMissingPath('setup_token');
        $member = $this->member();
        $this->signInThroughTheApi($member)->assertForbidden()->assertJsonPath('error', 'email_confirmation_required');

        $this->post($this->linkSentTo($member), ['password' => self::PASSWORD])->assertRedirect(route('login'));

        $this->signInThroughTheApi($member)->assertForbidden()->assertJsonPath('error', 'mfa_setup_required')->assertJsonStructure(['setup_token']);
    }

    #[Test]
    public function a_confirmed_email_is_reported_to_the_webhooks_once(): void
    {
        Queue::fake();
        $webhook = Webhook::factory()->create(['organization_id' => $this->organization->id, 'url' => 'https://example.com/webhook', 'is_active' => true, 'events' => ['authentication.email_verified']]);
        $member = $this->registeredMember();
        $link = $this->linkSentTo($member);
        $this->assertSame(0, WebhookDelivery::where('webhook_id', $webhook->id)->count());

        $this->post($link, ['password' => self::PASSWORD]);
        $member->fresh()->update(['name' => 'Renamed']);

        $delivery = WebhookDelivery::where('webhook_id', $webhook->id)->sole();
        $this->assertSame(['authentication.email_verified', $member->id, self::EMAIL], [$delivery->event_type, $delivery->payload['data']['user_id'], $delivery->payload['data']['email']]);
    }

    #[Test]
    public function a_mail_to_an_unconfirmed_address_repeats_nothing_the_stranger_wrote(): void
    {
        $this->registerInTheApi(['name' => 'Prize https://evil.example/x'])->assertCreated();
        $this->postJson('/api/v1/auth/password/email', ['email' => self::EMAIL])->assertOk();
        $member = $this->member();

        $mails = [
            Notification::sent($member, EmailConfirmationNotification::class)->sole()->toMail($member),
            Notification::sent($member, PasswordResetNotification::class)->sole()->toMail($member),
            (new PasswordChangedNotification)->toMail($member),
            (new SocialAccountLinkedNotification('google'))->toMail($member),
            (new SocialAccountUnlinkedNotification('google'))->toMail($member),
            (new NewDeviceLoginAlert('203.0.113.7', 'Visit https://evil.example/x'))->toMail($member),
            new MfaSetupConfirmation($member),
        ];

        foreach ($mails as $mail) {
            $this->assertStringNotContainsString('evil.example', (string) $mail->render());
        }
    }

    #[Test]
    public function a_name_is_never_rendered_as_a_link(): void
    {
        $member = User::factory()->create(['name' => 'Prize [Claim it](https://evil.example/x)']);

        foreach ([(new PasswordResetNotification('token'))->toMail($member)->render(), (new WelcomeEmail($member))->render()] as $mail) {
            $this->assertStringContainsString('[Claim it]', (string) $mail);
            $this->assertStringNotContainsString('href="https://evil.example/x"', (string) $mail);
        }
    }

    /**
     * @param  array<string, mixed>  $extra
     */
    private function registerInTheApi(array $extra = []): TestResponse
    {
        return $this->postJson('/api/v1/auth/register', array_filter([
            'name' => 'New Member',
            'email' => self::EMAIL,
            'password' => self::PASSWORD,
            'password_confirmation' => self::PASSWORD,
            'organization_slug' => 'alaska',
            'terms_accepted' => true,
            ...$extra,
        ]));
    }

    private function registeredMember(): User
    {
        $this->registerInTheApi()->assertCreated();
        $this->app['auth']->forgetGuards();

        return $this->member();
    }

    private function member(): User
    {
        return User::where('email', self::EMAIL)->sole();
    }

    private function invitedMember(): User
    {
        $invitation = Invitation::factory()->create([
            'organization_id' => $this->organization->id,
            'inviter_id' => $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner')->id,
            'email' => self::EMAIL,
            'role' => 'User',
        ]);
        $this->registerInTheApi(['organization_slug' => null, 'invitation_token' => $invitation->token])->assertCreated()->assertJsonStructure(['token' => ['access_token']]);
        $this->app['auth']->forgetGuards();

        return $this->member();
    }

    private function memberWhoChangedTheEmail(): User
    {
        $member = $this->createUser(['email' => 'old@example.com', 'password' => self::PASSWORD, 'organization_id' => $this->organization->id], 'Organization Owner');
        $this->actingAs($member, 'api')->putJson('/api/v1/profile', ['email' => self::EMAIL])->assertOk();
        $this->app['auth']->forgetGuards();

        return $this->member();
    }

    private function letTheDefaultRoleIntoThePanel(): void
    {
        foreach ($this->organization->roles()->with('permissions')->where('name', 'User')->get() as $role) {
            $role->givePermissionTo($this->organization->permissions()->where('name', 'admin.access')->where('guard_name', $role->guard_name)->sole());
        }
    }

    private function linkSentTo(User $user): string
    {
        $link = Notification::sent($user, EmailConfirmationNotification::class)->last()->toMail($user)->actionUrl;
        $this->assertIsString($link);

        return $link;
    }

    private function signInThroughTheApi(User $user): TestResponse
    {
        return $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => self::PASSWORD]);
    }

    private function signInOnThePage(User $user): TestResponse
    {
        return $this->from('/login')->post('/login', ['email' => $user->email, 'password' => self::PASSWORD]);
    }

    private function signInOnThePanel(User $user)
    {
        return Livewire::test(Login::class)->fillForm(['email' => $user->email, 'password' => self::PASSWORD])->call('authenticate');
    }

    private function requestPasswordGrant(User $user): TestResponse
    {
        $application = Application::factory()->create([
            'organization_id' => $user->organization_id,
            'allowed_grant_types' => ['password', 'refresh_token'],
            'client_secret' => 'client-secret',
        ]);
        $user->applications()->attach($application->id, ['granted_at' => now()]);

        return $this->postJson('/oauth/token', [
            'grant_type' => 'password',
            'client_id' => $application->client_id,
            'client_secret' => 'client-secret',
            'username' => $user->email,
            'password' => self::PASSWORD,
        ]);
    }

    private function signInWithTheDirectory(User $user): TestResponse
    {
        $directory = LdapConfiguration::factory()->create(['organization_id' => $this->organization->id, 'is_active' => true]);
        $user->forceFill(['ldap_configuration_id' => $directory->id])->save();
        $this->mock(LdapAuthService::class)->shouldReceive('authenticateUser')->andReturn($user);

        return $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'directory-password']);
    }

    private function startOnThePage(): string
    {
        $target = $this->get('/auth/social/google?'.http_build_query(['return_to' => url('/oauth/authorize?client_id=client-123&response_type=code')]))->headers->get('Location');
        parse_str((string) parse_url((string) $target, PHP_URL_QUERY), $query);

        return $query['state'];
    }

    private function signInWithGoogle(User $user, string $callback, string $state): TestResponse
    {
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'google', 'provider_id' => 'google-1', 'email' => $user->email]);
        $this->signInThroughFakedSocialiteAs('google', 'google-1', $user->email, ['email_verified' => true]);

        return $this->get("{$callback}?".http_build_query(['state' => $state, 'code' => 'provider-code']));
    }

    private function assertRefusedByTheApi(TestResponse $response): void
    {
        $response->assertForbidden()
            ->assertExactJson([
                'message' => EmailConfirmation::MESSAGE,
                'error' => 'email_confirmation_required',
                'error_description' => EmailConfirmation::MESSAGE,
            ]);
    }

    private function assertRefusedOnThePage(TestResponse $response): void
    {
        $response->assertRedirect(route('login'))->assertSessionHasErrors(['email' => EmailConfirmation::MESSAGE]);
    }

    private function assertRefusedByThePanel(TestResponse $response): void
    {
        $response->assertRedirect('/admin/login');
        PanelNotification::assertNotified(EmailConfirmation::MESSAGE);
    }
}
