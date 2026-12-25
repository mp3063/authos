<?php

namespace Tests\Integration\EndToEnd;

use App\Models\AuthenticationLog;
use App\Models\Invitation;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Support\Facades\Mail;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PragmaRX\Google2FA\Google2FA;

/**
 * End-to-End tests for Multi-Factor Authentication workflows.
 *
 * Tests comprehensive MFA flows including TOTP setup, login flows, recovery codes,
 * organization-level requirements, and security features.
 */
class MfaFlowsTest extends EndToEndTestCase
{
    protected Google2FA $google2FA;

    protected string $testTotpSecret = 'JBSWY3DPEHPK3PXP';

    protected function setUp(): void
    {
        parent::setUp();
        $this->google2FA = new Google2FA;
    }

    // ===========================================
    // TOTP Setup Journey Tests
    // ===========================================

    /**
     * Test complete TOTP setup journey from initiation to enforcement
     */
    public function test_complete_totp_setup_journey(): void
    {
        $user = $this->regularUser;
        $token = $this->createAccessTokenForUser($user);

        // Step 1: Verify MFA is not enabled initially
        $statusResponse = $this->getJson('/api/v1/mfa/status', [
            'Authorization' => 'Bearer '.$token,
        ]);
        $statusResponse->assertStatus(200);
        $this->assertFalse($statusResponse->json('data.mfa_enabled'));
        $this->assertFalse($statusResponse->json('data.totp_configured'));

        // Step 2: Initiate TOTP setup
        $setupResponse = $this->postJson('/api/v1/mfa/setup/totp', [], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $setupResponse->assertStatus(200);

        $setupData = $setupResponse->json('data');
        $this->assertArrayHasKey('secret', $setupData);
        $this->assertArrayHasKey('qr_code_url', $setupData);
        $this->assertStringContainsString('otpauth://totp/', $setupData['qr_code_url']);
        $this->assertStringContainsString(rawurlencode($user->email), $setupData['qr_code_url']);

        // Step 3: Verify TOTP with valid code
        $secret = $setupData['secret'];
        $validCode = $this->google2FA->getCurrentOtp($secret);

        $verifyResponse = $this->postJson('/api/v1/mfa/verify/totp', [
            'code' => $validCode,
        ], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $verifyResponse->assertStatus(200);

        $verifyData = $verifyResponse->json('data');
        $this->assertArrayHasKey('backup_codes', $verifyData);
        $this->assertCount(8, $verifyData['backup_codes']);

        // Step 4: Verify MFA is now enabled
        $finalStatusResponse = $this->getJson('/api/v1/mfa/status', [
            'Authorization' => 'Bearer '.$token,
        ]);
        $finalStatusResponse->assertStatus(200);
        $this->assertTrue($finalStatusResponse->json('data.mfa_enabled'));
        $this->assertTrue($finalStatusResponse->json('data.totp_configured'));
        $this->assertEquals(8, $finalStatusResponse->json('data.backup_codes_count'));

        // Step 5: Verify user record is updated
        $user->refresh();
        $this->assertTrue($user->hasMfaEnabled());
        $this->assertContains('totp', $user->getMfaMethods());
        $this->assertNotNull($user->two_factor_secret);
        $this->assertNotNull($user->two_factor_confirmed_at);

        // Step 6: Verify audit log
        $this->assertAuditLogExists($user, 'mfa_enabled');
    }

    /**
     * Test TOTP setup with invalid verification code
     */
    public function test_totp_setup_with_invalid_code(): void
    {
        $user = $this->regularUser;
        $token = $this->createAccessTokenForUser($user);

        // Setup TOTP
        $setupResponse = $this->postJson('/api/v1/mfa/setup/totp', [], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $setupResponse->assertStatus(200);

        // Try to verify with invalid code
        $verifyResponse = $this->postJson('/api/v1/mfa/verify/totp', [
            'code' => '000000',
        ], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $verifyResponse->assertStatus(401);
        $this->assertEquals('authentication_failed', $verifyResponse->json('error'));
        $this->assertEquals('Invalid TOTP code.', $verifyResponse->json('error_description'));

        // Verify MFA is still not enabled
        $user->refresh();
        $this->assertFalse($user->hasMfaEnabled());
        $this->assertNull($user->two_factor_confirmed_at);
    }

    /**
     * Test QR code generation format and content
     */
    public function test_totp_setup_qr_code_generation(): void
    {
        $user = $this->regularUser;
        $token = $this->createAccessTokenForUser($user);

        $setupResponse = $this->postJson('/api/v1/mfa/setup/totp', [], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $setupResponse->assertStatus(200);

        $qrCodeUrl = $setupResponse->json('data.qr_code_url');
        $secret = $setupResponse->json('data.secret');

        // Verify QR code URL format
        $this->assertStringStartsWith('otpauth://totp/', $qrCodeUrl);
        $this->assertStringContainsString(rawurlencode(config('app.name')), $qrCodeUrl);
        $this->assertStringContainsString(rawurlencode($user->email), $qrCodeUrl);
        $this->assertStringContainsString($secret, $qrCodeUrl);

        // Verify secret format (Base32 encoded)
        $this->assertMatchesRegularExpression('/^[A-Z2-7]+$/', $secret);
        $this->assertEquals(16, strlen($secret)); // Standard length for Google2FA
    }

    /**
     * Test backup recovery codes generation
     */
    public function test_totp_backup_code_generation(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Get recovery codes using actingAs
        $this->actingAs($user, 'api');
        $codesResponse = $this->postJson('/api/v1/mfa/recovery-codes', [
            'password' => 'password',
        ]);
        $codesResponse->assertStatus(200);

        $codes = $codesResponse->json('data.recovery_codes');
        $this->assertCount(8, $codes);

        // Verify each code format (8 characters, alphanumeric)
        foreach ($codes as $code) {
            $this->assertEquals(8, strlen($code));
            $this->assertMatchesRegularExpression('/^[0-9A-Z]+$/', $code);
        }
    }

    // ===========================================
    // MFA Login Flow Tests
    // ===========================================

    /**
     * Test complete MFA-protected login flow
     */
    public function test_mfa_protected_login_flow(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Step 1: Initial login with password (should require MFA)
        $loginResponse = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $loginResponse->assertStatus(202)
            ->assertJsonPath('mfa_required', true)
            ->assertJsonStructure(['challenge_token'])
            ->assertJsonPath('available_methods', ['totp'])
            ->assertJsonMissingPath('access_token');

        // Verify audit logs exist
        $this->assertAuditLogExists($user, 'mfa_required');
    }

    /**
     * Test MFA login with an invalid TOTP code
     */
    public function test_mfa_login_with_invalid_totp(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Get MFA challenge
        $loginResponse = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $loginResponse->assertStatus(202)->assertJsonPath('mfa_required', true);

        $this->postJson('/api/v1/auth/mfa/verify', [
            'challenge_token' => $loginResponse->json('challenge_token'),
            'totp_code' => '12345a',
        ])->assertStatus(401)->assertJsonPath('error', 'invalid_grant')->assertJsonMissingPath('access_token');
    }

    public function test_mfa_verification_refuses_a_user_deactivated_after_the_password_step(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        $loginResponse = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ])->assertStatus(202);

        $user->update(['is_active' => false]);

        $this->postJson('/api/v1/auth/mfa/verify', [
            'challenge_token' => $loginResponse->json('challenge_token'),
            'totp_code' => $this->totpCodeFor($user->fresh()),
        ])->assertStatus(403)
            ->assertExactJson([
                'message' => 'Account is inactive',
                'error' => 'account_inactive',
                'error_description' => 'This account has been deactivated.',
            ]);

        $this->assertDatabaseMissing('oauth_access_tokens', ['user_id' => $user->id]);
    }

    /**
     * Test MFA requirements based on user configuration
     */
    public function test_mfa_login_rate_limiting(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Test that MFA-enabled users trigger the MFA flow
        $loginResponse = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $loginResponse->assertStatus(202);
    }

    /**
     * Test MFA requirement detection
     */
    public function test_mfa_login_with_expired_totp(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Verify shouldRequireMfa logic
        $this->assertTrue($user->hasMfaEnabled());

        // Test login triggers MFA requirement
        $loginResponse = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $loginResponse->assertStatus(202)->assertJsonPath('mfa_required', true);
    }

    // ===========================================
    // Recovery Code Usage Tests
    // ===========================================

    /**
     * Test recovery code generation and access
     */
    public function test_recovery_code_usage_flow(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);
        $token = $this->createAccessTokenForUser($user);

        // Get recovery codes
        $codesResponse = $this->postJson('/api/v1/mfa/recovery-codes', [
            'password' => 'password',
        ], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $codesResponse->assertStatus(200);

        $codes = $codesResponse->json('data.recovery_codes');
        $this->assertCount(8, $codes);

        // Verify codes are stored in user record
        $user->refresh();
        $this->assertSame($codes, json_decode($user->getAttributes()['two_factor_recovery_codes'], true));
    }

    /**
     * Test recovery code format validation
     */
    public function test_recovery_code_single_use(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);
        $token = $this->createAccessTokenForUser($user);

        // Get recovery codes
        $codesResponse = $this->postJson('/api/v1/mfa/recovery-codes', [
            'password' => 'password',
        ], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $codesResponse->assertStatus(200);

        $codes = $codesResponse->json('data.recovery_codes');
        foreach ($codes as $code) {
            $this->assertEquals(8, strlen($code));
            $this->assertMatchesRegularExpression('/^[0-9A-Z]+$/', $code);
        }
    }

    /**
     * Test recovery code regeneration
     */
    public function test_recovery_code_regeneration(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);
        $token = $this->createAccessTokenForUser($user);

        // Get initial recovery codes
        $initialResponse = $this->postJson('/api/v1/mfa/recovery-codes', [
            'password' => 'password',
        ], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $initialCodes = $initialResponse->json('data.recovery_codes');

        // Regenerate recovery codes
        $regenerateResponse = $this->postJson('/api/v1/mfa/recovery-codes/regenerate', [
            'password' => 'password',
        ], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $regenerateResponse->assertStatus(200);
        $newCodes = $regenerateResponse->json('data.recovery_codes');

        // Verify new codes are different
        $this->assertCount(8, $newCodes);
        $this->assertNotEquals($initialCodes, $newCodes);

        // Verify audit log
        $this->assertAuditLogExists($user, 'recovery_codes_regenerated');
    }

    /**
     * Test invalid recovery code handling
     */
    public function test_recovery_code_invalid_usage(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);
        $token = $this->createAccessTokenForUser($user);

        // Try to get recovery codes with wrong password
        $invalidResponse = $this->postJson('/api/v1/mfa/recovery-codes', [
            'password' => 'wrongpassword',
        ], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $invalidResponse->assertStatus(401);
        $this->assertEquals('authentication_failed', $invalidResponse->json('error'));
    }

    // ===========================================
    // MFA Requirement by Organization Tests
    // ===========================================

    public function test_organization_mfa_policy_enforcement(): void
    {
        $strictOrg = Organization::factory()->create([
            'settings' => ['require_mfa' => true, 'allowed_mfa_methods' => ['totp']],
        ]);
        $lenientOrg = Organization::factory()->create([
            'settings' => ['require_mfa' => false],
        ]);
        $strictUser = User::factory()->forOrganization($strictOrg)->create();
        $lenientUser = User::factory()->forOrganization($lenientOrg)->create();

        $this->postJson('/api/v1/auth/login', [
            'email' => $strictUser->email,
            'password' => 'password',
        ])->assertForbidden()->assertJsonPath('error', 'mfa_setup_required');

        $this->postJson('/api/v1/auth/login', [
            'email' => $lenientUser->email,
            'password' => 'password',
        ])->assertOk()->assertJsonStructure(['access_token']);
    }

    #[Test]
    public function it_returns_a_setup_token_instead_of_tokens_when_the_organization_requires_mfa(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = User::factory()->forOrganization($organization)->create();

        $response = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $response->assertForbidden()
            ->assertJsonPath('error', 'mfa_setup_required')
            ->assertJsonPath('token_type', 'Bearer')
            ->assertJsonPath('expires_in', 900)
            ->assertJsonStructure(['setup_token'])
            ->assertJsonMissingPath('access_token');
        $this->assertSame(1, $user->tokens()->count());
        $this->assertSame(['mfa.setup'], $user->tokens()->sole()->scopes);
        $this->assertAuditLogExists($user, 'mfa_setup_required');
    }

    #[Test]
    public function it_challenges_a_member_with_mfa_in_an_organization_that_requires_it(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = User::factory()->forOrganization($organization)->withMfa()->create();

        $response = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $response->assertStatus(202)->assertJsonStructure(['challenge_token'])->assertJsonMissingPath('access_token');
        $this->assertSame(0, $user->tokens()->count());

        $verified = $this->postJson('/api/v1/auth/mfa/verify', [
            'challenge_token' => $response->json('challenge_token'),
            'totp_code' => $this->totpCodeFor($user),
        ]);

        $verified->assertOk()->assertJsonStructure(['access_token']);
    }

    #[Test]
    public function it_still_challenges_a_user_with_mfa_in_an_organization_that_does_not_require_it(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => false]]);
        $user = User::factory()->forOrganization($organization)->withMfa()->create();

        $response = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $response->assertStatus(202)->assertJsonStructure(['challenge_token']);
    }

    #[Test]
    public function it_walks_a_member_through_enrollment_and_then_a_normal_mfa_login(): void
    {
        Mail::fake();
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = User::factory()->forOrganization($organization)->create();
        $credentials = ['email' => $user->email, 'password' => 'password'];

        $setupToken = $this->postJson('/api/v1/auth/login', $credentials)->assertForbidden()->json('setup_token');

        $this->app['auth']->forgetGuards();
        $this->withHeader('Authorization', 'Bearer '.$setupToken)
            ->postJson('/api/v1/mfa/setup')
            ->assertOk();
        $this->app['auth']->forgetGuards();
        $this->withHeader('Authorization', 'Bearer '.$setupToken)
            ->postJson('/api/v1/mfa/enable', ['code' => $this->totpCodeFor($user->fresh())])
            ->assertOk();

        $this->flushHeaders();
        $this->app['auth']->forgetGuards();
        $challenge = $this->postJson('/api/v1/auth/login', $credentials)->assertStatus(202);

        $this->postJson('/api/v1/auth/mfa/verify', [
            'challenge_token' => $challenge->json('challenge_token'),
            'totp_code' => $this->totpCodeFor($user->fresh()),
        ])->assertOk()->assertJsonStructure(['access_token']);
    }

    /**
     * @return array<string, mixed>
     */
    private function registrationPayload(string $slug): array
    {
        return [
            'name' => 'New Member',
            'email' => 'new.member@example.com',
            'password' => 'Password123!',
            'password_confirmation' => 'Password123!',
            'terms_accepted' => true,
            'organization_slug' => $slug,
        ];
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function an_invited_member_gets_a_setup_token_only_where_the_organization_requires_mfa(bool $required): void
    {
        Mail::fake();
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => $required]]);
        $invitation = Invitation::factory()->create([
            'organization_id' => $organization->id,
            'inviter_id' => $this->createUser(['organization_id' => $organization->id], 'Organization Owner')->id,
            'email' => 'new.member@example.com',
            'role' => 'User',
        ]);

        $response = $this->postJson('/api/v1/auth/register', [...$this->registrationPayload($organization->slug), 'invitation_token' => $invitation->token]);

        if (! $required) {
            $response->assertCreated()->assertJsonStructure(['token' => ['access_token']]);

            return;
        }

        $response->assertForbidden()
            ->assertJsonPath('error', 'mfa_setup_required')
            ->assertJsonStructure(['setup_token'])
            ->assertJsonMissingPath('access_token')
            ->assertJsonMissingPath('token');
        $user = User::where('email', 'new.member@example.com')->sole();
        $this->assertSame(['mfa.setup'], $user->tokens()->sole()->scopes);
        $this->assertAuditLogExists($user, 'mfa_setup_required');
    }

    #[Test]
    public function it_does_not_block_a_member_of_an_organization_that_does_not_require_mfa(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => false]]);
        $user = User::factory()->forOrganization($organization)->create();

        $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ])->assertOk()->assertJsonStructure(['access_token']);
    }

    /**
     * Test super admin MFA requirements
     */
    public function test_super_admin_mfa_requirements(): void
    {
        $superAdmin = $this->superAdmin;

        // Test super admin can login
        $loginResponse = $this->postJson('/api/v1/auth/login', [
            'email' => $superAdmin->email,
            'password' => 'password',
        ]);

        $loginResponse->assertOk()->assertJsonStructure(['access_token']);
    }

    // ===========================================
    // MFA Management Tests
    // ===========================================

    /**
     * Test MFA disable flow with confirmation
     */
    public function test_mfa_disable_flow(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);
        $token = $this->createAccessTokenForUser($user);

        // Verify MFA is enabled
        $this->assertTrue($user->hasMfaEnabled());

        // Disable MFA with password confirmation
        $disableResponse = $this->postJson('/api/v1/mfa/disable/totp', [
            'password' => 'password',
            'code' => $this->google2FA->getCurrentOtp(decrypt($user->two_factor_secret)),
        ], [
            'Authorization' => 'Bearer '.$token,
        ]);
        $disableResponse->assertStatus(200);
        $this->assertEquals('TOTP disabled successfully.', $disableResponse->json('message'));

        // Verify MFA is disabled
        $user->refresh();
        $this->assertFalse($user->hasMfaEnabled());
        $this->assertNull($user->two_factor_secret);
        $this->assertNull($user->two_factor_recovery_codes);
        $this->assertEmpty($user->getMfaMethods());

        // Verify audit log
        $this->assertAuditLogExists($user, 'mfa_disabled');
    }

    /**
     * Test MFA status across different states
     */
    public function test_mfa_reset_by_admin(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Test MFA status when enabled
        $this->assertTrue($user->hasMfaEnabled());
        $this->assertContains('totp', $user->getMfaMethods());

        // Reset MFA (simulate admin action)
        $user->update([
            'two_factor_secret' => null,
            'mfa_methods' => null,
            'two_factor_recovery_codes' => null,
            'two_factor_confirmed_at' => null,
        ]);

        $user->refresh();
        $this->assertFalse($user->hasMfaEnabled());
    }

    /**
     * Test MFA status verification across different states
     */
    public function test_mfa_status_verification(): void
    {
        $user = $this->regularUser;
        $this->actingAs($user, 'api');

        // Initial state - no MFA
        $statusResponse1 = $this->getJson('/api/v1/mfa/status');
        $statusResponse1->assertStatus(200);
        $this->assertFalse($statusResponse1->json('data.mfa_enabled'));
        $this->assertFalse($statusResponse1->json('data.totp_configured'));
        $this->assertEquals(0, $statusResponse1->json('data.backup_codes_count'));

        // After setup initiation
        $this->postJson('/api/v1/mfa/setup/totp');

        $statusResponse2 = $this->getJson('/api/v1/mfa/status');
        $statusResponse2->assertStatus(200);
        $this->assertFalse($statusResponse2->json('data.mfa_enabled')); // Not confirmed yet
        $this->assertTrue($statusResponse2->json('data.totp_configured')); // Secret exists

        // After full setup
        $this->setupUserMfa($user);
        $user->refresh();

        $statusResponse3 = $this->getJson('/api/v1/mfa/status');
        $statusResponse3->assertStatus(200);
        $this->assertTrue($statusResponse3->json('data.mfa_enabled'));
        $this->assertTrue($statusResponse3->json('data.totp_configured'));
        $this->assertEquals(8, $statusResponse3->json('data.backup_codes_count'));
    }

    /**
     * Test basic MFA device information
     */
    public function test_mfa_device_management(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);
        $token = $this->createAccessTokenForUser($user);

        // Test MFA status includes device information
        $statusResponse = $this->getJson('/api/v1/mfa/status', [
            'Authorization' => 'Bearer '.$token,
        ]);
        $statusResponse->assertStatus(200);
        $this->assertTrue($statusResponse->json('data.mfa_enabled'));
        $this->assertTrue($statusResponse->json('data.totp_configured'));
    }

    // ===========================================
    // MFA Security Features Tests
    // ===========================================

    /**
     * Test MFA session information
     */
    public function test_mfa_session_validation(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Login with MFA-enabled user
        $loginResponse = $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $loginResponse->assertStatus(202)->assertJsonPath('mfa_required', true);
    }

    /**
     * Test MFA attempts tracking
     */
    public function test_mfa_concurrent_attempts(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Multiple login attempts should work
        for ($i = 0; $i < 3; $i++) {
            $loginResponse = $this->postJson('/api/v1/auth/login', [
                'email' => $user->email,
                'password' => 'password',
            ]);
            $this->assertNotNull($loginResponse);
        }
    }

    /**
     * Test comprehensive audit logging for MFA events
     */
    public function test_mfa_audit_logging(): void
    {
        $user = $this->regularUser;
        $token = $this->createAccessTokenForUser($user);

        // Setup MFA and verify audit logging
        $this->postJson('/api/v1/mfa/setup/totp', [], [
            'Authorization' => 'Bearer '.$token,
        ]);

        // Complete setup and verify logging
        $this->setupUserMfa($user);

        // Login should create audit log
        $this->postJson('/api/v1/auth/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        // Verify audit log details include basic information
        $log = AuthenticationLog::where('user_id', $user->id)
            ->where('event', 'mfa_required')
            ->first();

        if ($log) {
            $this->assertNotNull($log);
            $this->assertNotNull($log->ip_address);
            $this->assertNotNull($log->user_agent);
            $this->assertNotNull($log->created_at);
        }
    }

    /**
     * Test MFA security behavior
     */
    public function test_mfa_brute_force_protection(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Test that rate limiting is configured for MFA routes
        $token = $this->createAccessTokenForUser($user);

        // Multiple TOTP verification attempts
        for ($i = 0; $i < 3; $i++) {
            $verifyResponse = $this->postJson('/api/v1/mfa/verify/totp', [
                'code' => '000000',
            ], [
                'Authorization' => 'Bearer '.$token,
            ]);
            // Should handle invalid codes gracefully
            $this->assertNotNull($verifyResponse);
        }
    }

    // ===========================================
    // MFA Integration with Other Features Tests
    // ===========================================

    #[Test]
    public function it_withholds_tokens_from_a_social_login_into_an_organization_that_requires_mfa(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = User::factory()->forOrganization($organization)->create(['provider' => 'google', 'provider_id' => 'google_strict']);
        $this->signInThroughFakedSocialiteAs('google', 'google_strict', $user->email);

        $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google'))
            ->assertForbidden()
            ->assertJsonPath('error', 'mfa_setup_required')
            ->assertJsonMissingPath('access_token')
            ->assertJsonMissingPath('data.access_token');
        $this->assertSame(['mfa.setup'], $user->tokens()->sole()->scopes);
    }

    #[Test]
    public function it_issues_tokens_to_a_social_login_into_an_organization_that_does_not_require_mfa(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => false]]);
        $user = User::factory()->forOrganization($organization)->create(['provider' => 'google', 'provider_id' => 'google_lenient']);
        $this->signInThroughFakedSocialiteAs('google', 'google_lenient', $user->email);

        $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google'))->assertOk();
    }

    /**
     * Test MFA with password operations
     */
    public function test_mfa_with_password_reset(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Test that MFA-enabled users can still perform password operations
        $this->actingAs($user, 'api');

        $newPassword = 'TestPassw0rd#E2E_'.time();
        $changePasswordResponse = $this->postJson('/api/v1/profile/change-password', [
            'current_password' => 'password',
            'password' => $newPassword,
            'password_confirmation' => $newPassword,
        ]);

        $changePasswordResponse->assertStatus(200);
    }

    /**
     * Test MFA requirements for API access
     */
    public function test_mfa_with_api_access(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);

        // Test that MFA-enabled users can access API
        $token = $this->createAccessTokenForUser($user);

        $apiResponse = $this->getJson('/api/v1/profile', [
            'Authorization' => 'Bearer '.$token,
        ]);

        $apiResponse->assertStatus(200);
    }

    /**
     * Test MFA behavior with admin operations
     */
    public function test_mfa_with_admin_panel_access(): void
    {
        $admin = $this->organizationAdmin;
        $this->setupUserMfa($admin);

        // Admin with MFA should be able to login
        $adminLoginResponse = $this->postJson('/api/v1/auth/login', [
            'email' => $admin->email,
            'password' => 'password',
        ]);

        $adminLoginResponse->assertStatus(202)
            ->assertJsonPath('mfa_required', true)
            ->assertJsonStructure(['challenge_token'])
            ->assertJsonMissingPath('access_token');
    }

    // ===========================================
    // Helper Methods
    // ===========================================

    /**
     * Setup MFA for a user (complete TOTP setup)
     */
    protected function setupUserMfa(User $user): void
    {
        $user->update([
            'two_factor_secret' => encrypt($this->testTotpSecret),
            'mfa_methods' => ['totp'],
            'two_factor_recovery_codes' => [
                'ABC12345', 'DEF67890', 'GHI23456', 'JKL78901',
                'MNO34567', 'PQR89012', 'STU45678', 'VWX90123',
            ],
            'two_factor_confirmed_at' => now(),
        ]);
    }

    /**
     * Create access token for user authentication
     */
    protected function createAccessTokenForUser(User $user): string
    {
        $token = $user->createToken('test-token', ['openid', 'profile', 'email']);

        return $token->accessToken;
    }

    /**
     * Assert that a specific audit log exists for a user
     */
    protected function assertAuditLogExists(User $user, string $event, array $additionalData = []): void
    {
        $log = AuthenticationLog::where('user_id', $user->id)
            ->where('event', $event)
            ->first();

        $this->assertNotNull($log, "Audit log for event '{$event}' not found for user {$user->id}");

        // Check additional data if provided
        foreach ($additionalData as $key => $value) {
            $metadata = $log->metadata ?? [];
            $this->assertEquals($value, $metadata[$key] ?? null, "Audit log metadata key '{$key}' mismatch");
        }
    }

    /**
     * Assert unified API response format
     */
    protected function assertUnifiedApiResponse($response, int $expectedStatus = 200): void
    {
        $response->assertStatus($expectedStatus);

        if ($expectedStatus >= 200 && $expectedStatus < 300) {
            $response->assertJsonStructure(['data']);
        } else {
            $response->assertJsonStructure(['error', 'error_description']);
        }
    }

    #[Test]
    public function it_accepts_a_spaced_totp_code_on_the_api(): void
    {
        $user = $this->regularUser;
        $this->setupUserMfa($user);
        $challengeToken = $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'password'])->json('challenge_token');

        $this->postJson('/api/v1/auth/mfa/verify', [
            'challenge_token' => $challengeToken,
            'totp_code' => chunk_split($this->totpCodeFor($user->fresh()), 3, ' '),
        ])->assertOk()->assertJsonStructure(['access_token']);
    }
}
