<?php

namespace Tests\Feature\Auth;

use App\Events\Auth\LoginAttempted;
use App\Models\User;
use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class LoginScopesTest extends IntegrationTestCase
{
    #[Test]
    public function it_reaches_a_scope_gated_endpoint_with_a_scope_requested_at_login(): void
    {
        $organization = $this->createOrganization();
        $owner = $this->createApiOrganizationOwner(['organization_id' => $organization->id]);

        $token = $this->login($owner->email, ['openid', 'enterprise.audit.read']);

        $this->withToken($token)->getJson('/api/v1/enterprise/audit/exports')->assertOk();
    }

    #[Test]
    public function it_still_refuses_a_scope_gated_endpoint_without_the_scope(): void
    {
        $organization = $this->createOrganization();
        $owner = $this->createApiOrganizationOwner(['organization_id' => $organization->id]);

        $token = $this->login($owner->email, ['openid']);

        $this->withToken($token)->getJson('/api/v1/enterprise/audit/exports')->assertForbidden();
    }

    #[Test]
    public function it_does_not_let_a_requested_scope_bypass_permissions(): void
    {
        $organization = $this->createOrganization();
        $member = $this->createApiUser(['organization_id' => $organization->id]);

        $token = $this->login($member->email, ['openid', 'enterprise.audit.read']);

        $this->withToken($token)->getJson('/api/v1/enterprise/audit/exports')->assertForbidden();
    }

    #[Test]
    public function it_rejects_scopes_that_are_not_registered_or_grant_full_access(): void
    {
        $user = $this->createApiUser(['organization_id' => $this->createOrganization()->id]);

        foreach (['admin', '*', 'not.a.scope'] as $scope) {
            $this->postJson('/api/v1/auth/login', [
                'email' => $user->email,
                'password' => 'password',
                'scopes' => ['openid', $scope],
            ])->assertStatus(400)->assertJsonPath('error', 'invalid_request');
        }
    }

    #[Test]
    public function it_keeps_the_requested_scopes_through_the_mfa_challenge(): void
    {
        $owner = $this->withMfa($this->createApiOrganizationOwner(['organization_id' => $this->createOrganization()->id]));

        $response = $this->verifyMfa($this->challenge($owner, ['scopes' => ['openid', 'enterprise.audit.read']]));

        $response->assertOk()->assertJsonPath('scopes', 'openid enterprise.audit.read');
        $this->withToken($response->json('access_token'))->getJson('/api/v1/enterprise/audit/exports')->assertOk();
    }

    #[Test]
    public function it_ignores_scopes_sent_after_the_password_step(): void
    {
        $user = $this->withMfa($this->createApiUser(['organization_id' => $this->createOrganization()->id]));

        $response = $this->verifyMfa($this->challenge($user, ['scopes' => ['openid']]), ['scopes' => ['openid', 'users.manage']]);

        $response->assertOk()->assertJsonPath('scopes', 'openid');
        $this->assertSame([['openid']], $user->tokens()->pluck('scopes')->all());
    }

    #[Test]
    public function it_gives_the_same_default_scopes_with_and_without_mfa(): void
    {
        $organization = $this->createOrganization();
        $plain = $this->createApiUser(['organization_id' => $organization->id]);
        $protected = $this->withMfa($this->createApiUser(['organization_id' => $organization->id]));

        $this->postJson('/api/v1/auth/login', ['email' => $plain->email, 'password' => 'password'])->assertOk()->assertJsonPath('scopes', 'openid profile email');
        $this->verifyMfa($this->challenge($protected))->assertOk()->assertJsonPath('scopes', 'openid profile email');
    }

    #[Test]
    public function it_treats_an_empty_scope_list_the_same_with_and_without_mfa(): void
    {
        $organization = $this->createOrganization();
        $plain = $this->createApiUser(['organization_id' => $organization->id]);
        $protected = $this->withMfa($this->createApiUser(['organization_id' => $organization->id]));

        $this->login($plain->email, []);
        $this->verifyMfa($this->challenge($protected, ['scopes' => []]))->assertOk();

        $this->assertSame([['openid']], $plain->tokens()->pluck('scopes')->all());
        $this->assertSame([['openid']], $protected->tokens()->pluck('scopes')->all());
    }

    #[Test]
    public function it_reports_the_requested_scopes_with_the_login_attempt(): void
    {
        Event::fake([LoginAttempted::class]);
        $user = $this->createApiUser(['organization_id' => $this->createOrganization()->id]);

        $this->login($user->email, ['openid', 'users.read']);

        Event::assertDispatched(LoginAttempted::class, fn (LoginAttempted $event): bool => $event->metadata['scopes'] === 'openid users.read');
    }

    private function withMfa(User $user): User
    {
        $user->update(['two_factor_secret' => encrypt('JBSWY3DPEHPK3PXP'), 'mfa_methods' => ['totp'], 'two_factor_recovery_codes' => ['ABC12345'], 'two_factor_confirmed_at' => now()]);

        return $user;
    }

    private function challenge(User $user, array $input = []): string
    {
        return $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'password', ...$input])
            ->assertStatus(202)
            ->json('challenge_token');
    }

    private function verifyMfa(string $challengeToken, array $input = []): TestResponse
    {
        return $this->postJson('/api/v1/auth/mfa/verify', ['challenge_token' => $challengeToken, 'recovery_code' => 'ABC12345', ...$input]);
    }

    private function login(string $email, array $scopes): string
    {
        return $this->postJson('/api/v1/auth/login', [
            'email' => $email,
            'password' => 'password',
            'scopes' => $scopes,
        ])->assertOk()->json('access_token');
    }
}
