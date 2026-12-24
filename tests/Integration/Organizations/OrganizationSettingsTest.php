<?php

namespace Tests\Integration\Organizations;

use App\Events\OrganizationSettingsChangedEvent;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

/**
 * Organization Settings Integration Tests
 *
 * Tests organization-specific settings management including:
 * - Security settings (MFA, password policies)
 * - Lockout policies
 * - Session timeouts
 * - Notification preferences
 * - OAuth settings
 * - Settings validation and constraints
 * - Resetting to defaults
 *
 * Verifies:
 * - Settings are properly stored and retrieved
 * - Validation rules are enforced
 * - Settings affect behavior correctly
 * - Audit trail is maintained
 */
class OrganizationSettingsTest extends IntegrationTestCase
{
    protected User $user;

    protected Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = $this->createOrganization();
        $this->user = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
    }

    #[Test]
    public function test_can_update_security_settings(): void
    {
        // ARRANGE: Prepare security settings
        $securitySettings = [
            'settings' => [
                'require_mfa' => true,
                'allowed_ip_ranges' => ['192.168.1.0/24', '10.0.0.0/8'],
                'enforce_2fa_for_admins' => true,
            ],
        ];

        // ACT: Update security settings
        $response = $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $securitySettings);

        // ASSERT: Verify response
        $response->assertOk()
            ->assertJson([
                'data' => [
                    'settings' => [
                        'require_mfa' => true,
                        'enforce_2fa_for_admins' => true,
                    ],
                ],
            ]);

        // ASSERT: Verify database update
        $this->organization->refresh();
        $this->assertTrue($this->organization->settings['require_mfa']);
        $this->assertTrue($this->organization->settings['enforce_2fa_for_admins']);
        $this->assertIsArray($this->organization->settings['allowed_ip_ranges']);
    }

    #[Test]
    public function test_can_configure_lockout_policy(): void
    {
        // ARRANGE: Prepare lockout policy settings
        $lockoutSettings = [
            'settings' => [
                'lockout_policy' => [
                    'enabled' => true,
                    'max_attempts' => 5,
                    'lockout_duration' => 300, // 5 minutes
                    'progressive_lockout' => true,
                    'notify_user' => true,
                    'notify_admin' => true,
                ],
            ],
        ];

        // ACT: Update lockout policy
        $response = $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $lockoutSettings);

        // ASSERT: Verify response
        $response->assertOk();

        // ASSERT: Verify settings stored correctly
        $this->organization->refresh();
        $lockoutPolicy = $this->organization->settings['lockout_policy'];
        $this->assertTrue($lockoutPolicy['enabled']);
        $this->assertEquals(5, $lockoutPolicy['max_attempts']);
        $this->assertEquals(300, $lockoutPolicy['lockout_duration']);
        $this->assertTrue($lockoutPolicy['progressive_lockout']);
        $this->assertTrue($lockoutPolicy['notify_user']);
        $this->assertTrue($lockoutPolicy['notify_admin']);
    }

    #[Test]
    public function test_can_set_session_timeout(): void
    {
        // ARRANGE: Prepare session timeout settings
        $sessionSettings = [
            'settings' => [
                'session_timeout' => 300, // 5 minutes (minimum allowed)
            ],
        ];

        // ACT: Update session settings
        $response = $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $sessionSettings);

        // ASSERT: Verify response
        $response->assertOk();

        // ASSERT: Verify settings
        $this->organization->refresh();
        $this->assertEquals(300, $this->organization->settings['session_timeout']);
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function session_settings_that_nothing_reads_are_not_stored(bool $nested): void
    {
        $settings = [
            'session_timeout' => 900,
            'session_absolute_timeout' => 480,
            'session_idle_timeout' => 30,
            'session_lifetime' => 60,
            'require_reauth_for_sensitive' => true,
        ];

        $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $nested ? ['settings' => $settings] : $settings)
            ->assertOk();

        $stored = $this->organization->fresh()->settings;
        $this->assertSame(900, $stored['session_timeout']);
        $this->assertSame(['session_timeout'], array_keys(array_intersect_key($stored, $settings)));
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function the_change_event_names_the_settings_that_were_stored(bool $nested): void
    {
        Event::fake([OrganizationSettingsChangedEvent::class]);
        $settings = [
            'session_timeout' => null,
            'require_mfa' => true,
            'password_policy' => ['min_length' => 20],
            'branding' => ['primary_color' => '#112233'],
            'unknown' => 1,
        ];

        $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $nested ? ['settings' => $settings] : $settings)
            ->assertOk();

        $event = Event::dispatched(OrganizationSettingsChangedEvent::class)->sole()[0];
        $this->assertEqualsCanonicalizing(['session_timeout', 'require_mfa', 'password_policy'], $event->getPayload()['data']['changed_settings']);
    }

    #[Test]
    #[TestWith([[]])]
    #[TestWith([['unknown' => 1, 'branding' => ['primary_color' => '#112233']]])]
    public function a_request_that_stores_no_setting_sends_no_change_event(array $body): void
    {
        Event::fake([OrganizationSettingsChangedEvent::class]);

        $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $body)
            ->assertOk();

        Event::assertNotDispatched(OrganizationSettingsChangedEvent::class);
    }

    #[Test]
    public function test_can_update_notification_preferences(): void
    {
        // ARRANGE: Prepare notification preferences
        $notificationSettings = [
            'settings' => [
                'notifications' => [
                    'login_alerts' => true,
                    'security_incidents' => true,
                    'failed_login_threshold' => 3,
                    'new_user_notifications' => true,
                    'api_key_expiry_warning' => true,
                    'webhook_failure_alerts' => true,
                ],
            ],
        ];

        // ACT: Update notification preferences
        $response = $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $notificationSettings);

        // ASSERT: Verify response
        $response->assertOk();

        // ASSERT: Verify notification settings
        $this->organization->refresh();
        $notifications = $this->organization->settings['notifications'];
        $this->assertTrue($notifications['login_alerts']);
        $this->assertTrue($notifications['security_incidents']);
        $this->assertEquals(3, $notifications['failed_login_threshold']);
        $this->assertTrue($notifications['new_user_notifications']);
        $this->assertTrue($notifications['webhook_failure_alerts']);
    }

    #[Test]
    public function test_can_configure_oauth_settings(): void
    {
        // ARRANGE: Prepare OAuth settings
        $oauthSettings = [
            'settings' => [
                'oauth' => [
                    'enabled' => true,
                    'allow_implicit_flow' => false,
                    'require_pkce' => true,
                    'token_lifetime' => 3600, // 1 hour
                    'refresh_token_lifetime' => 2592000, // 30 days
                    'rotate_refresh_tokens' => true,
                    'allowed_scopes' => ['openid', 'profile', 'email'],
                ],
            ],
        ];

        // ACT: Update OAuth settings
        $response = $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $oauthSettings);

        // ASSERT: Verify response
        $response->assertOk();

        // ASSERT: Verify OAuth settings
        $this->organization->refresh();
        $oauth = $this->organization->settings['oauth'];
        $this->assertTrue($oauth['enabled']);
        $this->assertFalse($oauth['allow_implicit_flow']);
        $this->assertTrue($oauth['require_pkce']);
        $this->assertEquals(3600, $oauth['token_lifetime']);
        $this->assertTrue($oauth['rotate_refresh_tokens']);
        $this->assertIsArray($oauth['allowed_scopes']);
    }

    #[Test]
    public function test_mfa_enforcement_setting(): void
    {
        // ARRANGE: Enable MFA requirement
        $mfaSettings = [
            'settings' => [
                'require_mfa' => true,
                'mfa_grace_period' => 7, // days
                'mfa_methods' => ['totp', 'sms', 'email'],
            ],
        ];

        // ACT: Update MFA settings
        $response = $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $mfaSettings);

        // ASSERT: Verify response
        $response->assertOk();

        // ASSERT: Verify MFA is enforced
        $this->organization->refresh();
        $this->assertTrue($this->organization->settings['require_mfa']);
        $this->assertEquals(7, $this->organization->settings['mfa_grace_period']);
        $this->assertIsArray($this->organization->settings['mfa_methods']);
        $this->assertCount(3, $this->organization->settings['mfa_methods']);
    }

    #[Test]
    public function test_settings_constraints_validation(): void
    {
        // ARRANGE: Prepare invalid settings (constraints violation)
        $invalidSettings = [
            'settings' => [
                'session_timeout' => -10, // Negative timeout
                'password_policy' => [
                    'min_length' => 3, // Too short
                    'max_length' => 4, // Shorter than min
                ],
                'lockout_policy' => [
                    'max_attempts' => 0, // Zero attempts
                ],
            ],
        ];

        // ACT: Attempt to update with invalid settings
        $response = $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $invalidSettings);

        // ASSERT: Verify validation error
        $response->assertStatus(422);

        // ASSERT: Verify settings were not changed
        $this->organization->refresh();
        $this->assertNotEquals(-10, $this->organization->settings['session_timeout'] ?? null);
    }

    #[Test]
    public function test_can_reset_settings_to_defaults(): void
    {
        // ARRANGE: Modify settings away from defaults
        $this->organization->update([
            'settings' => [
                'require_mfa' => true,
                'session_timeout' => 999,
                'custom_setting' => 'custom_value',
            ],
        ]);

        // ACT: Reset to defaults
        $response = $this->actingAs($this->user, 'api')
            ->postJson("/api/v1/organizations/{$this->organization->id}/settings/reset");

        // ASSERT: Verify response
        $response->assertOk()
            ->assertJson([
                'message' => 'Settings reset to defaults successfully',
            ]);

        // ASSERT: Verify settings are reset
        $this->organization->refresh();
        $settings = $this->organization->settings;

        // Default values should be restored
        $this->assertFalse($settings['require_mfa'] ?? false);
        $this->assertNotEquals(999, $settings['session_timeout'] ?? 60);
        $this->assertSame('custom_value', $settings['custom_setting']);
    }

    #[Test]
    public function a_reset_touches_only_what_the_settings_endpoint_can_change(): void
    {
        $kept = [
            'security' => ['auto_pruning_enabled' => true, 'retention_period_days' => 30],
            'enterprise_features' => ['ldap_enabled' => true, 'audit_logs_enabled' => false],
            'ldap_config' => ['host' => 'ldap.example.com'],
            'auth0' => ['organization_id' => 'org_1'],
        ];
        $written = [
            'require_mfa' => true,
            'allowed_ip_ranges' => ['10.0.0.0/8'],
            'enforce_2fa_for_admins' => true,
            'allowed_domains' => ['example.com'],
            'sso_enabled' => true,
            'mfa_grace_period' => 7,
            'mfa_methods' => ['totp'],
            'session_timeout' => 900,
            'lockout_policy' => ['enabled' => true],
            'password_policy' => ['min_length' => 14, 'max_length' => 64],
            'notifications' => ['login_alerts' => true],
            'oauth' => ['enabled' => true],
        ];
        $this->organization->update(['settings' => $kept]);
        $this->actingAs($this->user, 'api')->putJson("/api/v1/organizations/{$this->organization->id}/settings", $written)->assertOk();
        $this->assertEquals([...$kept, ...$written], $this->organization->fresh()->settings);

        $this->postJson("/api/v1/organizations/{$this->organization->id}/settings/reset")->assertOk();

        $this->assertEquals([...$kept, ...Organization::DEFAULT_SETTINGS], $this->organization->fresh()->settings);
    }

    #[Test]
    #[TestWith([['allow_registration' => false], false])]
    #[TestWith([['allow_registration' => '0'], '0'])]
    #[TestWith([['allow_registration' => true], true])]
    #[TestWith([[], false])]
    public function a_reset_keeps_the_registration_setting(array $settings, mixed $kept): void
    {
        $this->organization->update(['settings' => ['require_mfa' => true, 'session_timeout' => 900, ...$settings]]);

        $response = $this->actingAs($this->user, 'api')
            ->postJson("/api/v1/organizations/{$this->organization->id}/settings/reset")
            ->assertOk();

        $expected = [...Organization::DEFAULT_SETTINGS, 'allow_registration' => $kept];
        $this->assertEquals($expected, $this->organization->fresh()->settings);
        $this->assertSame($kept, $this->organization->fresh()->settings['allow_registration']);
        $this->assertSame($expected, $response->json('data.settings'));
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function registration_can_be_closed_and_opened_again(bool $nested): void
    {
        $send = fn (mixed $value) => $this->actingAs($this->user, 'api')->putJson(
            "/api/v1/organizations/{$this->organization->id}/settings",
            $nested ? ['settings' => ['allow_registration' => $value]] : ['allow_registration' => $value],
        );

        $send(false)->assertOk()->assertJsonPath('data.settings.allow_registration', false);
        $this->assertFalse($this->organization->fresh()->allowsRegistration());

        $send(null)->assertUnprocessable();
        $this->assertFalse($this->organization->fresh()->allowsRegistration());

        $send(true)->assertOk();
        $this->assertTrue($this->organization->fresh()->allowsRegistration());
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function branding_is_not_a_setting(bool $nested): void
    {
        $body = ['require_mfa' => true, 'branding' => ['primary_color' => 'not a colour']];

        $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $nested ? ['settings' => $body] : $body)
            ->assertOk()
            ->assertJsonPath('data.settings.require_mfa', true)
            ->assertJsonMissingPath('data.settings.branding');
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function password_rules_that_nothing_applies_are_not_stored(bool $nested): void
    {
        $this->organization->update(['settings' => ['password_policy' => ['min_length' => 10, 'require_symbols' => true]]]);
        $body = ['password_expiry_days' => 90, 'password_policy' => ['max_length' => 64, 'prevent_reuse' => 5, 'expiry_days' => 90, 'expiry_warning_days' => 7, 'unknown' => 1]];

        $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $nested ? ['settings' => $body] : $body)
            ->assertOk();

        $this->assertEquals(['password_policy' => ['min_length' => 10, 'require_symbols' => true, 'max_length' => 64]], $this->organization->fresh()->settings);
    }

    #[Test]
    #[TestWith([['min_length' => 14], ['max_length' => 10]])]
    #[TestWith([['max_length' => 12], ['min_length' => 14]])]
    #[TestWith([['max_length' => 12], ['min_length' => 14], false])]
    public function a_password_length_range_that_is_empty_with_the_stored_policy_is_refused(array $stored, array $sent, bool $nested = true): void
    {
        $this->organization->update(['settings' => ['password_policy' => $stored]]);

        $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $nested ? ['settings' => ['password_policy' => $sent]] : ['password_policy' => $sent])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(($nested ? 'settings.' : '').'password_policy.max_length');

        $this->assertSame(['password_policy' => $stored], $this->organization->fresh()->settings);
    }

    #[Test]
    public function an_empty_length_range_that_is_already_stored_does_not_block_other_policy_changes(): void
    {
        $this->organization->update(['settings' => ['password_policy' => ['min_length' => 12, 'max_length' => 10]]]);

        $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", ['password_policy' => ['require_symbols' => true]])
            ->assertOk();

        $this->assertTrue($this->organization->fresh()->settings['password_policy']['require_symbols']);
    }

    #[Test]
    public function a_stored_policy_that_is_only_text_can_be_replaced(): void
    {
        $this->organization->update(['settings' => ['password_policy' => 'strict']]);

        $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", ['password_policy' => ['min_length' => 12]])
            ->assertOk();

        $this->assertSame(['min_length' => 12], $this->organization->fresh()->settings['password_policy']);
    }

    #[Test]
    public function test_password_policy_settings(): void
    {
        // ARRANGE: Prepare comprehensive password policy
        $passwordPolicy = [
            'settings' => [
                'password_policy' => [
                    'min_length' => 12,
                    'max_length' => 128,
                    'require_uppercase' => true,
                    'require_lowercase' => true,
                    'require_numbers' => true,
                    'require_symbols' => true,
                    'prevent_common_passwords' => true,
                ],
            ],
        ];

        // ACT: Update password policy
        $response = $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $passwordPolicy);

        // ASSERT: Verify response
        $response->assertOk();

        // ASSERT: Verify password policy is stored
        $this->organization->refresh();
        $policy = $this->organization->settings['password_policy'];
        $this->assertEquals(12, $policy['min_length']);
        $this->assertEquals(128, $policy['max_length']);
        $this->assertTrue($policy['require_uppercase']);
        $this->assertTrue($policy['require_lowercase']);
        $this->assertTrue($policy['require_numbers']);
        $this->assertTrue($policy['require_symbols']);
        $this->assertTrue($policy['prevent_common_passwords']);
    }

    #[Test]
    public function test_partial_settings_update(): void
    {
        // ARRANGE: Set initial settings
        $this->organization->update([
            'settings' => [
                'require_mfa' => true,
                'session_timeout' => 300,
                'password_policy' => [
                    'min_length' => 8,
                ],
            ],
        ]);

        // ACT: Update only one setting
        $partialUpdate = [
            'settings' => [
                'session_timeout' => 360, // 6 minutes
            ],
        ];

        $response = $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $partialUpdate);

        // ASSERT: Verify response
        $response->assertOk();

        // ASSERT: Verify only session_timeout changed, other settings preserved
        $this->organization->refresh();
        $this->assertEquals(360, $this->organization->settings['session_timeout']);
        $this->assertTrue($this->organization->settings['require_mfa']); // Preserved
        $this->assertEquals(8, $this->organization->settings['password_policy']['min_length']); // Preserved
    }

    #[Test]
    public function test_settings_affect_organization_behavior(): void
    {
        // ARRANGE: Enable strict security settings
        $strictSettings = [
            'settings' => [
                'require_mfa' => true,
                'lockout_policy' => [
                    'enabled' => true,
                    'max_attempts' => 3,
                ],
                'session_timeout' => 300, // Minimum allowed timeout
            ],
        ];

        // ACT: Apply strict settings
        $response = $this->actingAs($this->user, 'api')
            ->putJson("/api/v1/organizations/{$this->organization->id}/settings", $strictSettings);

        // ASSERT: Verify settings applied
        $response->assertOk();
        $this->organization->refresh();

        // ASSERT: Verify settings can be retrieved
        $getResponse = $this->actingAs($this->user, 'api')
            ->getJson("/api/v1/organizations/{$this->organization->id}/settings");

        $getResponse->assertOk()
            ->assertJson([
                'data' => [
                    'require_mfa' => true,
                    'session_timeout' => 300,
                ],
            ]);
    }

    #[Test]
    public function test_unauthorized_user_cannot_modify_settings(): void
    {
        // ARRANGE: Create a fresh organization with known settings for this test
        $testOrg = $this->createOrganization(['settings' => ['require_mfa' => false]]);

        // ARRANGE: Create user from different organization
        $otherOrg = $this->createOrganization();
        $otherUser = $this->createUser(['organization_id' => $otherOrg->id]);

        // ACT: Attempt to modify settings
        $response = $this->actingAs($otherUser, 'api')
            ->putJson("/api/v1/organizations/{$testOrg->id}/settings", [
                'settings' => ['require_mfa' => true],
            ]);

        // ASSERT: Verify access denied
        $response->assertNotFound();

        // ASSERT: Verify no changes were made
        $testOrg->refresh();
        $this->assertFalse(
            $testOrg->settings['require_mfa'] ?? false,
            'The require_mfa setting should remain unchanged after unauthorized attempt'
        );
    }
}
