<?php

namespace Tests\Integration\Security;

use App\Models\Organization;
use App\Models\User;
use App\Services\Auth\MfaChallengeStore;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use PHPUnit\Framework\Attributes\Test;
use PragmaRX\Google2FA\Google2FA;
use Tests\Integration\IntegrationTestCase;

class PendingSignInEndsTest extends IntegrationTestCase
{
    #[Test]
    public function it_refuses_an_api_challenge_started_before_a_password_change(): void
    {
        [$user, $secret] = $this->userWithTotp();
        $challenge = app(MfaChallengeStore::class)->create($user);

        $user->update(['password' => Hash::make('changed-password')]);

        $this->postJson('/api/v1/auth/mfa/verify', ['challenge_token' => $challenge, 'totp_code' => (new Google2FA)->getCurrentOtp($secret)])
            ->assertUnauthorized();
        $this->assertSame(0, $user->tokens()->count());
    }

    #[Test]
    public function it_accepts_a_challenge_when_nothing_changed(): void
    {
        [$user, $secret] = $this->userWithTotp();
        $challenge = app(MfaChallengeStore::class)->create($user);

        $this->postJson('/api/v1/auth/mfa/verify', ['challenge_token' => $challenge, 'totp_code' => (new Google2FA)->getCurrentOtp($secret)])
            ->assertOk();
    }

    #[Test]
    public function it_refuses_a_hosted_challenge_started_before_a_password_change(): void
    {
        [$user, $secret] = $this->userWithTotp();
        $this->post('/login', ['email' => $user->email, 'password' => 'password123'])->assertRedirect('/login/mfa');

        $user->update(['password' => Hash::make('changed-password')]);

        $this->post('/login/mfa', ['code' => (new Google2FA)->getCurrentOtp($secret)])->assertRedirect('/login');
        $this->assertGuest('web');
    }

    #[Test]
    public function it_refuses_an_mfa_setup_started_before_a_password_change(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = User::factory()->create(['organization_id' => $organization->id, 'password' => Hash::make('password123')]);
        $this->post('/login', ['email' => $user->email, 'password' => 'password123'])->assertRedirect('/mfa/setup');
        $this->get('/mfa/setup')->assertOk();

        $user->update(['password' => Hash::make('changed-password')]);

        $this->post('/mfa/setup', ['code' => (new Google2FA)->getCurrentOtp(decrypt($user->fresh()->two_factor_secret))])->assertRedirect('/login');
        $this->assertGuest('web');
        $this->assertFalse($user->fresh()->hasMfaEnabled());
    }

    #[Test]
    public function it_does_not_enroll_a_user_deactivated_during_the_setup(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = User::factory()->create(['organization_id' => $organization->id, 'password' => Hash::make('password123')]);
        $this->post('/login', ['email' => $user->email, 'password' => 'password123'])->assertRedirect('/mfa/setup');
        $this->get('/mfa/setup')->assertOk();
        $secret = decrypt($user->fresh()->two_factor_secret);

        $user->update(['is_active' => false]);

        $this->post('/mfa/setup', ['code' => (new Google2FA)->getCurrentOtp($secret)])
            ->assertRedirect('/login')
            ->assertSessionHasErrors(['email' => 'This account has been deactivated.']);
        $this->assertFalse($user->fresh()->hasMfaEnabled());
        $this->get('/mfa/setup')->assertRedirect('/login');
    }

    #[Test]
    public function it_drops_an_unused_reset_link_on_a_password_change(): void
    {
        $user = User::factory()->create();
        Password::broker()->createToken($user);

        $user->update(['password' => Hash::make('changed-password')]);

        $this->assertSame(0, DB::table('password_reset_tokens')->where('email', $user->email)->count());
    }

    /**
     * @return array{0: User, 1: string}
     */
    private function userWithTotp(): array
    {
        $secret = (new Google2FA)->generateSecretKey();
        $user = User::factory()->create([
            'password' => Hash::make('password123'),
            'two_factor_secret' => encrypt($secret),
            'two_factor_confirmed_at' => now(),
            'mfa_methods' => ['totp'],
        ]);

        return [$user, $secret];
    }
}
