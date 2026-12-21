<?php

namespace Tests\Integration\Auth;

use App\Mail\MfaSetupConfirmation;
use App\Models\Application;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class HostedMfaSetupTest extends IntegrationTestCase
{
    private string $password = 'secret-password';

    #[Test]
    public function it_enrolls_a_user_whose_organization_requires_mfa_and_continues_to_authorize(): void
    {
        $this->freezeTime();
        $user = $this->userWhoMustEnrol();
        $authorizeUrl = $this->authorizeUrlFor($user);
        $this->get($authorizeUrl)->assertRedirect(route('login'));

        $this->post('/login', ['email' => $user->email, 'password' => $this->password, 'remember' => '1'])
            ->assertRedirect(route('mfa.setup'));
        $setup = $this->get('/mfa/setup');

        $setup->assertOk()->assertViewIs('auth.mfa-setup')->assertSee(decrypt($user->fresh()->two_factor_secret));
        $this->assertGuest('web');

        $response = $this->post('/mfa/setup', ['code' => $this->totpCodeFor($user->fresh())]);

        $response->assertOk()->assertViewIs('auth.mfa-setup')->assertSee($authorizeUrl);
        $response->assertCookie(Auth::guard('web')->getRecallerName());
        $this->assertAuthenticatedAs($user, 'web');
        $this->assertTrue($user->fresh()->hasMfaEnabled());
        $this->assertSame(now()->timestamp, session('auth_time'));
        $this->assertNull(session('login.mfa_setup_user_id'));
        $this->assertAuthenticationLogged(['user_id' => $user->id, 'event' => 'mfa_enabled']);
        $this->assertAuthenticationLogged(['user_id' => $user->id, 'event' => 'login_success']);

        $this->get($authorizeUrl)->assertOk()->assertSee('name="auth_token"', false);
    }

    #[Test]
    public function it_does_not_sign_in_before_the_code_is_confirmed(): void
    {
        $user = $this->userWhoMustEnrol();
        $authorizeUrl = $this->authorizeUrlFor($user);

        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->get('/mfa/setup')->assertOk();

        $this->get($authorizeUrl)->assertRedirect(route('login'));
        $this->assertGuest('web');
        $this->assertFalse($user->fresh()->hasMfaEnabled());
    }

    #[Test]
    public function it_does_not_sign_in_a_user_deactivated_during_enrollment(): void
    {
        $user = $this->userWhoMustEnrol();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->get('/mfa/setup')->assertOk();
        $user->update(['is_active' => false]);

        $response = $this->post('/mfa/setup', ['code' => $this->totpCodeFor($user->fresh())]);

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'This account has been deactivated.']);
        $this->assertGuest('web');
        $this->assertNull(session('login.mfa_setup_user_id'));
    }

    #[Test]
    public function it_rejects_a_wrong_enrollment_code(): void
    {
        $user = $this->userWhoMustEnrol();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->get('/mfa/setup');
        $secret = decrypt($user->fresh()->two_factor_secret);

        $response = $this->from('/mfa/setup')->post('/mfa/setup', ['code' => '000000']);

        $response->assertRedirect('/mfa/setup');
        $response->assertSessionHasErrors(['code' => 'The verification code is invalid.']);
        $this->assertGuest('web');
        $this->assertFalse($user->fresh()->hasMfaEnabled());
        $this->get('/mfa/setup')->assertOk()->assertSee($secret);
    }

    #[Test]
    public function it_shows_recovery_codes_once(): void
    {
        $user = $this->userWhoMustEnrol();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->get('/mfa/setup');
        $code = $this->totpCodeFor($user->fresh());

        $response = $this->post('/mfa/setup', ['code' => $code]);

        $recoveryCodes = $user->fresh()->two_factor_recovery_codes;
        $this->assertCount(8, $recoveryCodes);
        foreach ($recoveryCodes as $recoveryCode) {
            $response->assertSee($recoveryCode);
        }

        $reload = $this->get('/mfa/setup');
        $resubmit = $this->post('/mfa/setup', ['code' => $code]);

        foreach ([$reload, $resubmit] as $repeat) {
            $repeat->assertRedirect();
            $repeat->assertDontSee($recoveryCodes[0]);
        }
    }

    #[Test]
    public function it_sends_a_missing_or_stale_setup_back_to_login(): void
    {
        $this->get('/mfa/setup')->assertRedirect(route('login'));
        $this->post('/mfa/setup', ['code' => '123456'])->assertRedirect(route('login'));

        $enrolled = User::factory()->withMfa()->create([
            'organization_id' => Organization::factory()->create(['settings' => ['require_mfa' => true]])->id,
        ]);
        $this->withSession(['login.mfa_setup_user_id' => $enrolled->id]);

        $this->get('/mfa/setup')->assertRedirect(route('login'));
        $this->post('/mfa/setup', ['code' => $this->totpCodeFor($enrolled)])->assertRedirect(route('login'));
        $this->assertGuest('web');
        $this->assertNull(session('login.mfa_setup_user_id'));
    }

    #[Test]
    public function it_sends_a_setup_older_than_ten_minutes_back_to_login(): void
    {
        $user = $this->userWhoMustEnrol();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->get('/mfa/setup')->assertOk();

        $this->travel(11)->minutes();

        $this->get('/mfa/setup')->assertRedirect(route('login'));
        $response = $this->post('/mfa/setup', ['code' => $this->totpCodeFor($user->fresh())]);
        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => 'Your sign-in has expired. Please sign in again.']);
        $this->assertGuest('web');
        $this->assertFalse($user->fresh()->hasMfaEnabled());
        $this->assertNull(session('login.mfa_setup_user_id'));
    }

    #[Test]
    public function it_ends_the_setup_after_five_wrong_codes(): void
    {
        $user = $this->userWhoMustEnrol();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->get('/mfa/setup')->assertOk();

        foreach (range(1, 4) as $attempt) {
            $this->from('/mfa/setup')->post('/mfa/setup', ['code' => '000000'])->assertRedirect('/mfa/setup');
        }
        $this->from('/mfa/setup')->post('/mfa/setup', ['code' => '000000'])->assertRedirect(route('login'));

        $this->assertNull(session('login.mfa_setup_user_id'));
        $this->assertNull(session('login.mfa_setup_attempts'));
        $response = $this->post('/mfa/setup', ['code' => $this->totpCodeFor($user->fresh())]);
        $response->assertRedirect(route('login'));
        $this->assertGuest('web');
        $this->assertFalse($user->fresh()->hasMfaEnabled());
    }

    #[Test]
    public function it_still_accepts_a_correct_code_within_ten_minutes(): void
    {
        $user = $this->userWhoMustEnrol();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->get('/mfa/setup')->assertOk();
        $this->from('/mfa/setup')->post('/mfa/setup', ['code' => '000000']);

        $this->travel(9)->minutes();

        $this->post('/mfa/setup', ['code' => $this->totpCodeFor($user->fresh())])->assertOk()->assertViewIs('auth.mfa-setup');
        $this->assertAuthenticatedAs($user, 'web');
        $this->assertTrue($user->fresh()->hasMfaEnabled());
    }

    #[Test]
    public function it_keeps_the_api_mfa_setup_contract(): void
    {
        $user = User::factory()->create(['mfa_methods' => null]);

        $setup = $this->actingAs($user, 'api')->postJson('/api/v1/mfa/setup/totp');

        $setup->assertOk()
            ->assertExactJsonStructure(['success', 'data' => ['secret', 'qr_code_url', 'backup_codes'], 'message'])
            ->assertJsonPath('success', true)
            ->assertJsonPath('data.secret', decrypt($user->fresh()->two_factor_secret))
            ->assertJsonPath('data.backup_codes', [])
            ->assertJsonPath('message', 'TOTP setup initiated. Please verify to complete setup.');
        $this->assertStringStartsWith('otpauth://totp/', $setup->json('data.qr_code_url'));

        $this->actingAs($user, 'api')->postJson('/api/v1/mfa/verify/totp', ['code' => '000000'])
            ->assertStatus(401)
            ->assertExactJson(['error' => 'authentication_failed', 'error_description' => 'Invalid TOTP code.']);

        $verify = $this->actingAs($user, 'api')->postJson('/api/v1/mfa/verify/totp', ['code' => $this->totpCodeFor($user->fresh())]);

        $verify->assertOk()
            ->assertExactJsonStructure(['data' => ['backup_codes'], 'message'])
            ->assertJsonPath('data.backup_codes', $user->fresh()->two_factor_recovery_codes)
            ->assertJsonPath('message', 'TOTP enabled successfully. Please store your backup codes safely.');

        $this->actingAs($user->fresh(), 'api')->postJson('/api/v1/mfa/setup/totp')
            ->assertStatus(409)
            ->assertExactJson([
                'success' => false,
                'error' => 'resource_conflict',
                'error_description' => 'MFA is already enabled for this account.',
            ]);
    }

    private function userWhoMustEnrol(): User
    {
        return User::factory()->create([
            'organization_id' => Organization::factory()->create(['settings' => ['require_mfa' => true]])->id,
            'password' => Hash::make($this->password),
            'mfa_methods' => null,
            'two_factor_secret' => null,
        ]);
    }

    private function authorizeUrlFor(User $user): string
    {
        $application = Application::factory()->create([
            'organization_id' => $user->organization_id,
            'redirect_uris' => ['https://app.example.com/callback'],
            'allowed_grant_types' => ['authorization_code', 'refresh_token'],
        ]);
        $user->applications()->attach($application->id, ['granted_at' => now()]);

        return url('/oauth/authorize?'.http_build_query([
            'client_id' => $application->client_id,
            'code_challenge' => $this->generatePkceChallenge()['challenge'],
            'code_challenge_method' => 'S256',
            'redirect_uri' => 'https://app.example.com/callback',
            'response_type' => 'code',
            'scope' => 'openid',
            'state' => 'state-123',
        ]));
    }

    #[Test]
    public function it_mails_a_setup_confirmation_on_hosted_enrollment_with_a_spaced_code(): void
    {
        Mail::fake();
        $user = $this->userWhoMustEnrol();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->get('/mfa/setup');

        $this->post('/mfa/setup', ['code' => chunk_split($this->totpCodeFor($user->fresh()), 3, ' ')])->assertOk();

        Mail::assertQueued(MfaSetupConfirmation::class, fn (MfaSetupConfirmation $mail): bool => $mail->hasTo($user->email));
    }
}
