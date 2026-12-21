<?php

namespace Tests\Integration\Auth;

use App\Models\AccountLockout;
use App\Models\Application;
use App\Models\IpBlocklist;
use App\Models\Organization;
use App\Models\User;
use App\Services\Auth\MfaChallengeStore;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class HostedLoginTest extends IntegrationTestCase
{
    private string $password = 'secret-password';

    #[Test]
    public function it_sends_a_guest_from_authorize_to_the_hosted_login_and_back(): void
    {
        $user = $this->loginUser();
        $application = Application::factory()->create([
            'organization_id' => $user->organization_id,
            'redirect_uris' => ['https://app.example.com/callback'],
            'allowed_grant_types' => ['authorization_code', 'refresh_token'],
        ]);
        $user->applications()->attach($application->id, ['granted_at' => now()]);
        $authorizeUrl = url('/oauth/authorize?'.http_build_query([
            'client_id' => $application->client_id,
            'code_challenge' => $this->generatePkceChallenge()['challenge'],
            'code_challenge_method' => 'S256',
            'redirect_uri' => 'https://app.example.com/callback',
            'response_type' => 'code',
            'scope' => 'openid',
            'state' => 'state-123',
        ]));

        $this->get($authorizeUrl)->assertRedirect(route('login'));
        $response = $this->post('/login', ['email' => $user->email, 'password' => $this->password]);

        $response->assertRedirect($authorizeUrl);
        $this->assertAuthenticatedAs($user, 'web');
    }

    #[Test]
    public function it_lets_a_non_admin_user_sign_in(): void
    {
        $this->freezeTime();
        $user = $this->loginUser();

        $this->get('/login')->assertOk()->assertViewIs('auth.login')->assertSee('name="password"', false);
        $response = $this->post('/login', ['email' => $user->email, 'password' => $this->password]);

        $response->assertRedirect('/');
        $this->assertAuthenticatedAs($user, 'web');
        $this->assertSame(now()->timestamp, session('auth_time'));
        $this->assertAuthenticationLogged(['user_id' => $user->id, 'event' => 'login_success']);
    }

    #[Test]
    public function it_shows_an_error_for_wrong_credentials_and_records_the_failure(): void
    {
        $user = $this->loginUser();

        $response = $this->from('/login')->post('/login', ['email' => $user->email, 'password' => 'wrong-password']);

        $response->assertRedirect('/login');
        $response->assertSessionHasErrors(['email' => 'These credentials do not match our records.']);
        $this->assertGuest('web');
        $this->assertDatabaseHas('failed_login_attempts', [
            'email' => $user->email,
            'failure_reason' => 'invalid_credentials',
        ]);
        $this->assertAuthenticationLogged(['user_id' => $user->id, 'event' => 'login_failed']);
    }

    #[Test]
    public function it_refuses_an_inactive_account(): void
    {
        $user = $this->loginUser(['is_active' => false]);

        $response = $this->from('/login')->post('/login', ['email' => $user->email, 'password' => $this->password]);

        $response->assertRedirect('/login');
        $response->assertSessionHasErrors(['email' => 'This account has been deactivated.']);
        $this->assertGuest('web');
    }

    #[Test]
    public function it_refuses_a_locked_account_with_the_lockout_message(): void
    {
        $this->freezeSecond();
        $user = $this->loginUser();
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

        $response = $this->from('/login')->post('/login', ['email' => $user->email, 'password' => $this->password]);

        $response->assertRedirect('/login');
        $response->assertSessionHasErrors([
            'email' => 'Your account has been temporarily locked due to multiple failed login attempts. Please try again in 30 minute(s).',
        ]);
        $this->assertGuest('web');
    }

    #[Test]
    public function it_limits_hosted_login_per_email_and_ip_with_a_message(): void
    {
        $user = $this->loginUser();

        for ($attempt = 0; $attempt < 5; $attempt++) {
            $this->from('/login')->post('/login', ['email' => $user->email, 'password' => 'wrong-password']);
        }

        $limited = $this->from('/login')->post('/login', ['email' => $user->email, 'password' => 'wrong-password']);
        $limited->assertRedirect('/login');
        $this->assertStringStartsWith('Too many attempts. Try again in', session('errors')->first('email'));

        $this->from('/login')->post('/login', ['email' => 'someone-else@example.com', 'password' => 'wrong-password'])
            ->assertRedirect('/login')
            ->assertSessionHasErrors(['email' => 'These credentials do not match our records.']);
    }

    #[Test]
    public function it_answers_an_array_email_with_a_validation_error(): void
    {
        $this->from('/login')->post('/login', ['email' => ['someone@example.com'], 'password' => 'wrong-password'])
            ->assertRedirect('/login')
            ->assertSessionHasErrors('email');
    }

    #[Test]
    public function it_does_not_share_the_hosted_limit_with_api_login(): void
    {
        $user = $this->loginUser();
        $apiUser = $this->loginUser();

        for ($attempt = 0; $attempt < 10; $attempt++) {
            $this->postJson('/api/v1/auth/login', ['email' => $apiUser->email, 'password' => $this->password]);
        }
        $this->postJson('/api/v1/auth/login', ['email' => $apiUser->email, 'password' => $this->password])->assertStatus(429);

        $this->post('/login', ['email' => $user->email, 'password' => $this->password])->assertRedirect();
        $this->assertAuthenticatedAs($user, 'web');
    }

    #[Test]
    public function it_refuses_a_blocked_ip(): void
    {
        IpBlocklist::create([
            'ip_address' => '127.0.0.1',
            'block_type' => 'manual',
            'reason' => 'Test block',
            'blocked_at' => now(),
            'is_active' => true,
        ]);
        $user = $this->loginUser();

        $response = $this->from('/login')->post('/login', ['email' => $user->email, 'password' => $this->password]);

        $response->assertRedirect('/login');
        $response->assertSessionHasErrors(['email' => 'Access denied']);
        $this->assertGuest('web');
        $this->assertDatabaseMissing('authentication_logs', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_sends_a_user_who_must_enrol_in_mfa_to_the_setup_page(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = $this->loginUser(['organization_id' => $organization->id]);

        $response = $this->post('/login', ['email' => $user->email, 'password' => $this->password]);

        $response->assertRedirect('/mfa/setup');
        $this->assertSame($user->id, session('login.mfa_setup_user_id'));
        $this->assertGuest('web');
    }

    #[Test]
    public function it_requires_the_totp_code_for_a_user_with_mfa(): void
    {
        $this->freezeTime();
        $user = $this->mfaUser();

        $login = $this->post('/login', ['email' => $user->email, 'password' => $this->password, 'remember' => '1']);

        $login->assertRedirect(route('login.mfa'));
        $this->assertGuest('web');
        $this->get('/login/mfa')->assertOk()->assertViewIs('auth.mfa-challenge');

        $wrongCode = $this->from('/login/mfa')->post('/login/mfa', ['code' => '000000']);

        $wrongCode->assertRedirect('/login/mfa');
        $wrongCode->assertSessionHasErrors(['code' => 'The verification code is invalid.']);
        $this->assertGuest('web');

        $response = $this->post('/login/mfa', ['code' => $this->totpCodeFor($user)]);

        $response->assertRedirect('/');
        $response->assertCookie(Auth::guard('web')->getRecallerName());
        $this->assertAuthenticatedAs($user, 'web');
        $this->assertSame(now()->timestamp, session('auth_time'));
        $this->assertNull(session('login.mfa_challenge'));
        $this->assertAuthenticationLogged(['user_id' => $user->id, 'event' => 'login_success']);
    }

    #[Test]
    public function it_does_not_sign_in_a_user_deactivated_before_the_mfa_code(): void
    {
        $user = $this->mfaUser();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password])->assertRedirect(route('login.mfa'));
        $user->update(['is_active' => false]);

        $response = $this->post('/login/mfa', ['code' => $this->totpCodeFor($user)]);

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'This account has been deactivated.']);
        $this->assertGuest('web');
        $this->assertNull(session('login.mfa_challenge'));
    }

    #[Test]
    public function it_accepts_a_recovery_code_once(): void
    {
        $user = $this->mfaUser();
        $recoveryCode = $user->two_factor_recovery_codes[0];

        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->post('/login/mfa', ['code' => $recoveryCode])->assertRedirect('/');

        $this->assertAuthenticatedAs($user, 'web');
        $this->assertNotContains($recoveryCode, $user->fresh()->two_factor_recovery_codes);

        $this->post('/logout');
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $reused = $this->from('/login/mfa')->post('/login/mfa', ['code' => $recoveryCode]);

        $reused->assertRedirect('/login/mfa');
        $reused->assertSessionHasErrors(['code' => 'The verification code is invalid.']);
        $this->assertGuest('web');
    }

    #[Test]
    public function it_gives_up_once_wrong_codes_lock_the_account(): void
    {
        $user = $this->mfaUser();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);

        for ($attempt = 1; $attempt <= 3; $attempt++) {
            $this->from('/login/mfa')->post('/login/mfa', ['code' => '000000'])->assertRedirect('/login/mfa');
        }
        $fourth = $this->from('/login/mfa')->post('/login/mfa', ['code' => '000000']);

        $fourth->assertRedirect(route('login'));
        $this->assertStringContainsString('temporarily locked', session('errors')->first('email'));
        $this->assertNull(session('login.mfa_challenge'));

        $this->post('/login/mfa', ['code' => $this->totpCodeFor($user)])->assertRedirect(route('login'));
        $this->assertGuest('web');
    }

    #[Test]
    public function it_refuses_a_correct_code_once_the_attempt_budget_is_spent(): void
    {
        $user = $this->mfaUser();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $challenges = app(MfaChallengeStore::class);
        for ($attempt = 1; $attempt <= 5; $attempt++) {
            $challenges->recordAttempt(session('login.mfa_challenge'));
        }

        $response = $this->post('/login/mfa', ['code' => $this->totpCodeFor($user)]);

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'Too many attempts. Please sign in again.']);
        $this->assertGuest('web');
        $this->assertNull(session('login.mfa_challenge'));
    }

    #[Test]
    public function it_regenerates_the_session_on_login(): void
    {
        $user = $this->loginUser();
        $this->get('/login');
        $sessionIdBefore = session()->getId();

        $this->withCookie(config('session.cookie'), $sessionIdBefore)
            ->post('/login', ['email' => $user->email, 'password' => $this->password]);

        $this->assertAuthenticatedAs($user, 'web');
        $this->assertNotSame($sessionIdBefore, session()->getId());
    }

    #[Test]
    public function it_still_sends_admin_guests_to_the_panel_login(): void
    {
        $this->get('/admin')->assertRedirect(route('filament.admin.auth.login'));
    }

    #[Test]
    public function it_logs_out(): void
    {
        $user = $this->loginUser();
        $this->actingAs($user, 'web');

        $response = $this->post('/logout');

        $response->assertRedirect('/');
        $this->assertGuest('web');
    }

    private function loginUser(array $attributes = []): User
    {
        return User::factory()->create([
            'password' => Hash::make($this->password),
            'mfa_methods' => null,
            ...$attributes,
        ]);
    }

    private function mfaUser(): User
    {
        return User::factory()->withMfa()->create(['password' => Hash::make($this->password)]);
    }

    #[Test]
    public function it_accepts_a_totp_code_typed_with_a_space_on_the_hosted_challenge(): void
    {
        $user = $this->mfaUser();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);

        $this->post('/login/mfa', ['code' => chunk_split($this->totpCodeFor($user), 3, ' ')])->assertRedirect('/');

        $this->assertAuthenticatedAs($user, 'web');
        $this->assertDatabaseMissing('authentication_logs', ['user_id' => $user->id, 'event' => 'mfa_verification_failed']);
    }
}
