<?php

namespace Tests\Integration\Security;

use App\Models\User;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Hash;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class MfaLockoutTest extends IntegrationTestCase
{
    private string $password = 'secret-password';

    #[Test]
    public function it_records_a_wrong_hosted_mfa_code_as_a_failed_mfa_attempt(): void
    {
        $user = $this->mfaUser();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);

        $this->from('/login/mfa')->post('/login/mfa', ['code' => '000000'])->assertRedirect('/login/mfa');

        $this->assertDatabaseHas('failed_login_attempts', [
            'email' => $user->email,
            'attempt_type' => 'mfa',
            'failure_reason' => 'mfa_invalid_code',
        ]);
        $logs = $this->mfaFailureLogs($user);
        $this->assertCount(1, $logs);
        $this->assertSame('totp', $logs->first()->metadata['method']);
    }

    #[Test]
    public function it_locks_the_account_after_three_wrong_codes_across_two_password_logins(): void
    {
        $user = $this->mfaUser();

        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->from('/login/mfa')->post('/login/mfa', ['code' => '000000']);
        $this->from('/login/mfa')->post('/login/mfa', ['code' => '000000']);
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        $this->from('/login/mfa')->post('/login/mfa', ['code' => '000000']);

        $this->assertDatabaseHas('account_lockouts', ['email' => $user->email]);
    }

    #[Test]
    public function it_refuses_the_correct_hosted_code_once_the_account_is_locked(): void
    {
        $user = $this->mfaUser();
        $this->post('/login', ['email' => $user->email, 'password' => $this->password]);
        for ($attempt = 1; $attempt <= 3; $attempt++) {
            $this->from('/login/mfa')->post('/login/mfa', ['code' => '000000']);
        }

        $response = $this->post('/login/mfa', ['code' => $this->totpCodeFor($user)]);

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors('email');
        $this->assertStringContainsString('temporarily locked', session('errors')->first('email'));
        $this->assertGuest('web');
        $this->assertNull(session('login.mfa_challenge'));
    }

    #[Test]
    public function it_records_a_wrong_api_mfa_code_as_a_failed_mfa_attempt(): void
    {
        $user = $this->mfaUser();
        $token = $this->apiChallengeToken($user);

        $this->postJson('/api/v1/auth/mfa/verify', ['challenge_token' => $token, 'totp_code' => '000000'])
            ->assertStatus(401);

        $this->assertDatabaseHas('failed_login_attempts', [
            'email' => $user->email,
            'attempt_type' => 'mfa',
            'failure_reason' => 'mfa_invalid_code',
        ]);
        $logs = $this->mfaFailureLogs($user);
        $this->assertCount(1, $logs);
        $this->assertSame('totp', $logs->first()->metadata['method']);
    }

    #[Test]
    public function it_refuses_the_correct_api_code_once_the_account_is_locked(): void
    {
        $user = $this->mfaUser();
        $token = $this->apiChallengeToken($user);
        for ($attempt = 1; $attempt <= 3; $attempt++) {
            $this->postJson('/api/v1/auth/mfa/verify', ['challenge_token' => $token, 'totp_code' => '000000'])
                ->assertStatus(401);
        }

        $this->postJson('/api/v1/auth/mfa/verify', ['challenge_token' => $token, 'totp_code' => $this->totpCodeFor($user)])
            ->assertStatus(403)
            ->assertJsonPath('error', 'account_locked')
            ->assertJsonMissingPath('access_token');
    }

    #[Test]
    public function password_failures_are_still_recorded_as_password_attempts(): void
    {
        $user = $this->mfaUser();

        $this->post('/login', ['email' => $user->email, 'password' => 'wrong-password']);

        $this->assertDatabaseHas('failed_login_attempts', [
            'email' => $user->email,
            'attempt_type' => 'password',
            'failure_reason' => 'invalid_credentials',
        ]);
    }

    private function mfaUser(): User
    {
        return User::factory()->withMfa()->create(['password' => Hash::make($this->password)]);
    }

    private function apiChallengeToken(User $user): string
    {
        return $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => $this->password])
            ->assertStatus(202)
            ->json('challenge_token');
    }

    private function mfaFailureLogs(User $user): Collection
    {
        return $user->authenticationLogs()->where('event', 'mfa_verification_failed')->where('success', false)->get();
    }
}
