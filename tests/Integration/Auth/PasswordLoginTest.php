<?php

namespace Tests\Integration\Auth;

use App\Enums\LoginResult;
use App\Events\Auth\LoginFailed;
use App\Events\Auth\LoginSuccessful;
use App\Events\AuthLoginEvent;
use App\Models\AccountLockout;
use App\Models\IpBlocklist;
use App\Models\User;
use App\Services\Auth\PasswordLogin;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class PasswordLoginTest extends IntegrationTestCase
{
    private PasswordLogin $passwordLogin;

    protected function setUp(): void
    {
        parent::setUp();

        $this->passwordLogin = app(PasswordLogin::class);
    }

    #[Test]
    public function it_returns_blocked_with_the_ip_blocked_response_for_a_blocklisted_ip(): void
    {
        IpBlocklist::create([
            'ip_address' => '10.0.0.9',
            'block_type' => 'manual',
            'reason' => 'Test block',
            'blocked_at' => now(),
            'is_active' => true,
        ]);
        $user = $this->loginUser();

        $outcome = $this->passwordLogin->attempt($this->loginRequest('10.0.0.9'), $user->email, 'secret-password', null);

        $this->assertSame(LoginResult::Blocked, $outcome->result);
        $this->assertSame(403, $outcome->blockedResponse->getStatusCode());
        $this->assertSame('ip_blocked', $outcome->blockedResponse->getData(true)['error']);
        $this->assertDatabaseMissing('authentication_logs', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_returns_blocked_with_the_account_locked_response_for_a_locked_account(): void
    {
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

        $outcome = $this->passwordLogin->attempt($this->loginRequest(), $user->email, 'secret-password', null);

        $this->assertSame(LoginResult::Blocked, $outcome->result);
        $this->assertSame(403, $outcome->blockedResponse->getStatusCode());
        $this->assertSame('account_locked', $outcome->blockedResponse->getData(true)['error']);
    }

    #[Test]
    public function it_dispatches_login_failed_for_bad_credentials(): void
    {
        Event::fake([LoginFailed::class]);
        $user = $this->loginUser();

        $outcome = $this->passwordLogin->attempt($this->loginRequest(), $user->email, 'wrong-password', 'client-1');

        $this->assertSame(LoginResult::InvalidCredentials, $outcome->result);
        Event::assertDispatched(LoginFailed::class, fn (LoginFailed $event): bool => $event->reason === 'invalid_credentials'
            && $event->email === $user->email
            && $event->clientId === 'client-1'
            && $event->metadata === ['endpoint' => 'api/v1/auth/login', 'method' => 'POST']);
    }

    #[Test]
    public function it_records_a_failed_attempt_and_auth_log_for_bad_credentials(): void
    {
        $user = $this->loginUser();

        $outcome = $this->passwordLogin->attempt($this->loginRequest(), $user->email, 'wrong-password', null);

        $this->assertSame(LoginResult::InvalidCredentials, $outcome->result);
        $this->assertDatabaseHas('failed_login_attempts', [
            'email' => $user->email,
            'failure_reason' => 'invalid_credentials',
        ]);
        $this->assertDatabaseHas('authentication_logs', [
            'user_id' => $user->id,
            'event' => 'login_failed',
            'success' => false,
        ]);
    }

    #[Test]
    public function it_returns_inactive_and_logs_login_blocked_for_an_inactive_account(): void
    {
        $user = $this->loginUser(['is_active' => false]);

        $outcome = $this->passwordLogin->attempt($this->loginRequest(), $user->email, 'secret-password', null);

        $this->assertSame(LoginResult::Inactive, $outcome->result);
        $this->assertTrue($outcome->user->is($user));
        $this->assertDatabaseHas('failed_login_attempts', [
            'email' => $user->email,
            'failure_reason' => 'account_inactive',
        ]);
        $this->assertDatabaseHas('authentication_logs', ['user_id' => $user->id, 'event' => 'login_blocked']);
    }

    #[Test]
    public function it_returns_mfa_setup_required_when_the_organization_requires_mfa_and_none_is_enrolled(): void
    {
        $organization = $this->createOrganization(['settings' => ['require_mfa' => true]]);
        $user = $this->loginUser(['organization_id' => $organization->id]);

        $outcome = $this->passwordLogin->attempt($this->loginRequest(), $user->email, 'secret-password', null);

        $this->assertSame(LoginResult::MfaSetupRequired, $outcome->result);
        $this->assertTrue($outcome->user->is($user));
        $this->assertDatabaseMissing('authentication_logs', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_returns_mfa_required_and_logs_it_for_a_user_with_mfa_enabled(): void
    {
        $user = $this->loginUser(['mfa_methods' => ['totp']]);

        $outcome = $this->passwordLogin->attempt($this->loginRequest(), $user->email, 'secret-password', null);

        $this->assertSame(LoginResult::MfaRequired, $outcome->result);
        $this->assertTrue($outcome->user->is($user));
        $this->assertDatabaseHas('authentication_logs', ['user_id' => $user->id, 'event' => 'mfa_required']);
        $this->assertSame(0, $user->tokens()->count());
    }

    #[Test]
    public function it_returns_success_without_issuing_tokens_or_firing_login_successful(): void
    {
        Event::fake([LoginSuccessful::class]);
        $user = $this->loginUser();

        $outcome = $this->passwordLogin->attempt($this->loginRequest(), $user->email, 'secret-password', null);

        $this->assertSame(LoginResult::Success, $outcome->result);
        $this->assertTrue($outcome->user->is($user));
        $this->assertSame(0, $user->tokens()->count());
        $this->assertDatabaseMissing('authentication_logs', ['user_id' => $user->id]);
        Event::assertNotDispatched(LoginSuccessful::class);
    }

    #[Test]
    public function it_completes_a_successful_login_with_events_and_auth_log(): void
    {
        Event::fake([LoginSuccessful::class, AuthLoginEvent::class]);
        $user = $this->loginUser();

        $this->passwordLogin->completeSuccessfulLogin($this->loginRequest(), $user, 'client-1', ['openid', 'email']);

        Event::assertDispatched(LoginSuccessful::class, fn (LoginSuccessful $event): bool => $event->user->is($user)
            && $event->clientId === 'client-1'
            && $event->scopes === ['openid', 'email']);
        Event::assertDispatched(AuthLoginEvent::class);
        $this->assertDatabaseHas('authentication_logs', ['user_id' => $user->id, 'event' => 'login_success']);
    }

    private function loginUser(array $attributes = []): User
    {
        return User::factory()->create(array_merge([
            'password' => Hash::make('secret-password'),
            'mfa_methods' => null,
        ], $attributes));
    }

    private function loginRequest(string $ip = '127.0.0.1'): Request
    {
        return Request::create('/api/v1/auth/login', 'POST', [], [], [], [
            'REMOTE_ADDR' => $ip,
            'HTTP_USER_AGENT' => 'PasswordLoginTest',
        ]);
    }
}
