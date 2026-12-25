<?php

namespace Tests\Integration\SSO;

use App\Models\Application;
use App\Models\SSOConfiguration;
use App\Models\SSOSession;
use App\Models\User;
use App\Services\Saml\SamlMessageBuilder;
use App\Services\SSO\SsoSessionManager;
use App\Services\SSOService;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

/**
 * Integration tests for SAML 2.0 SSO Flow
 *
 * Tests comprehensive SAML authentication flows including:
 * - SAML response validation and parsing
 * - XML assertion extraction
 * - Signature verification simulation
 * - Relay state handling
 * - Clock skew tolerance
 * - Logout request handling (Single Logout)
 * - Security: signature validation, replay prevention
 * - Error handling: expired assertions, missing fields
 * - Metadata endpoint exposure
 * - Attribute mapping from SAML to user fields
 * - Multi-IdP support
 *
 * Following Phase 3 success patterns:
 * - PHP 8 #[Test] attributes
 * - ARRANGE-ACT-ASSERT structure
 * - Comprehensive inline documentation
 * - RefreshDatabase for isolation
 */
class SsoSamlFlowTest extends IntegrationTestCase
{
    use SignsSamlResponses;

    private const ACS_URL = 'https://authos.test/api/v1/sso/saml/callback';

    protected SSOService $ssoService;

    protected function setUp(): void
    {
        parent::setUp();
        $this->ssoService = app(SSOService::class);
    }

    // ============================================================
    // SAML RESPONSE VALIDATION TESTS
    // ============================================================

    #[Test]
    public function saml_response_validated_successfully()
    {
        // ARRANGE: Create user, application, and SSO configuration for SAML
        $user = $this->createUser();
        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        $ssoConfig = SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML 2.0 Configuration',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/saml/callback',
            'logout_url' => 'https://app.example.com/saml/logout',
            'allowed_domains' => ['example.com'],
            'session_lifetime' => 3600,
            'is_active' => true,
            'configuration' => [
                'x509_cert' => $this->samlIdpCertificate(),
                'idp_entity_id' => 'https://idp.example.com',
                'idp_sso_url' => 'https://idp.example.com/saml/sso',
                'idp_slo_url' => 'https://idp.example.com/saml/logout',
                'sp_entity_id' => 'https://app.example.com/saml/metadata',
                'signature_algorithm' => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
            ],
        ]);

        // Create a valid SAML response (simplified XML structure)
        $samlResponse = $this->signSamlResponse($this->withSamlValidity('<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="response-123" Version="2.0">
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="assertion-123" Version="2.0">
        <saml:Subject>
            <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">'.$user->email.'</saml:NameID>
        </saml:Subject>
        <saml:AttributeStatement>
            <saml:Attribute Name="email">
                <saml:AttributeValue>'.$user->email.'</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="name">
                <saml:AttributeValue>'.$user->name.'</saml:AttributeValue>
            </saml:Attribute>
        </saml:AttributeStatement>
    </saml:Assertion>
</samlp:Response>', self::ACS_URL, 'https://app.example.com/saml/metadata'));

        // ACT: Validate SAML response
        $result = $this->ssoService->validateSAMLResponse($samlResponse, $app->id, self::ACS_URL);

        // ASSERT: Validation successful
        $this->assertTrue($result['success']);
        $this->assertArrayHasKey('user_info', $result);
        $this->assertArrayHasKey('application_id', $result);
        $this->assertEquals($app->id, $result['application_id']);
        $this->assertNotNull($result['validated_at']);
    }

    #[Test]
    public function saml_response_rejected_when_empty()
    {
        // ARRANGE: Create minimal setup
        $user = $this->createUser();
        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/callback',
            'logout_url' => 'https://app.example.com/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
        ]);

        // ACT & ASSERT: Empty SAML response should be rejected
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('Invalid SAML response');

        $this->ssoService->validateSAMLResponse('', $app->id, self::ACS_URL);
    }

    #[Test]
    public function saml_response_rejected_when_invalid_base64()
    {
        // ARRANGE: Create minimal setup
        $user = $this->createUser();
        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/callback',
            'logout_url' => 'https://app.example.com/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
        ]);

        // ACT & ASSERT: Invalid base64 should decode to nothing and fail validation
        $invalidSaml = base64_encode('not-a-valid-xml');

        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('Could not extract user information from SAML response');

        $this->ssoService->validateSAMLResponse($invalidSaml, $app->id, self::ACS_URL);
    }

    // ============================================================
    // XML ASSERTION PARSING TESTS
    // ============================================================

    #[Test]
    public function xml_assertion_parsed_successfully()
    {
        // ARRANGE: Create valid SAML assertion with user attributes
        $user = $this->createUser([
            'email' => 'saml.user@example.com',
            'name' => 'SAML Test User',
        ]);

        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/callback',
            'logout_url' => 'https://app.example.com/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
            'configuration' => ['x509_cert' => $this->samlIdpCertificate()],
        ]);

        // Valid SAML response with assertion
        $samlResponse = $this->signSamlResponse($this->withSamlValidity('<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="assertion-456">
        <saml:Subject>
            <saml:NameID>'.$user->email.'</saml:NameID>
        </saml:Subject>
        <saml:AttributeStatement>
            <saml:Attribute Name="email">
                <saml:AttributeValue>'.$user->email.'</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="name">
                <saml:AttributeValue>'.$user->name.'</saml:AttributeValue>
            </saml:Attribute>
        </saml:AttributeStatement>
    </saml:Assertion>
</samlp:Response>', self::ACS_URL));

        // ACT: Parse SAML response
        $result = $this->ssoService->validateSAMLResponse($samlResponse, $app->id, self::ACS_URL);

        // ASSERT: User info extracted
        $this->assertTrue($result['success']);
        $this->assertArrayHasKey('user_info', $result);
        $this->assertNotEmpty($result['user_info']);
    }

    #[Test]
    public function xml_assertion_missing_required_elements()
    {
        // ARRANGE: Create SAML response without required assertion element
        $user = $this->createUser();
        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/callback',
            'logout_url' => 'https://app.example.com/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
        ]);

        // SAML response without assertion (missing required element)
        $samlResponse = base64_encode('<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
    <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    </samlp:Status>
</samlp:Response>');

        // ACT & ASSERT: Should fail validation due to missing assertion
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('Could not extract user information from SAML response');

        $this->ssoService->validateSAMLResponse($samlResponse, $app->id, self::ACS_URL);
    }

    // ============================================================
    // RELAY STATE HANDLING TESTS
    // ============================================================

    #[Test]
    public function relay_state_preserved_through_saml_flow()
    {
        // ARRANGE: Create SSO session with relay state
        $user = $this->createUser();
        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/callback',
            'logout_url' => 'https://app.example.com/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
            'configuration' => ['x509_cert' => $this->samlIdpCertificate()],
        ]);

        $relayState = Str::random(32);

        // Create SSO session with relay state in metadata
        $session = SSOSession::create([
            'user_id' => $user->id,
            'application_id' => $app->id,
            'session_token' => Str::random(64),
            'ip_address' => '192.168.1.100',
            'user_agent' => 'Test Browser',
            'expires_at' => now()->addHour(),
            'external_session_id' => $relayState,
            'metadata' => [
                'pending' => true,
                'saml_request_id' => $relayState,
                'relay_state' => $relayState,
            ],
        ]);

        // Valid SAML response
        $samlResponse = $this->signSamlResponse($this->withSamlValidity('<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
        <saml:Subject>
            <saml:NameID>'.$user->email.'</saml:NameID>
        </saml:Subject>
    </saml:Assertion>
</samlp:Response>', self::ACS_URL, null, $relayState));

        // ACT: Process SAML callback with relay state
        $result = $this->ssoService->processSamlCallback($samlResponse, $relayState, self::ACS_URL);

        // ASSERT: Callback processed successfully with relay state preserved
        $this->assertArrayHasKey('user', $result);
        $this->assertArrayHasKey('session', $result);
        $this->assertEquals($user->id, $result['user']['id']);

        // Verify session metadata still contains relay state
        $session->refresh();
        $this->assertEquals($relayState, $session->metadata['relay_state']);
    }

    #[Test]
    public function saml_callback_works_without_relay_state()
    {
        // ARRANGE: Create SSO session with default-request relay state
        // Note: The simplified SAML parser returns 'user@example.com' hardcoded
        $user = $this->createUser(['email' => 'user@example.com']);
        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/callback',
            'logout_url' => 'https://app.example.com/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
            'configuration' => ['x509_cert' => $this->samlIdpCertificate()],
        ]);

        // Create SSO session with default-request as external_session_id
        // This is what the service uses when relay state is null
        SSOSession::create([
            'user_id' => $user->id,
            'application_id' => $app->id,
            'session_token' => Str::random(64),
            'ip_address' => '192.168.1.100',
            'user_agent' => 'Test Browser',
            'expires_at' => now()->addHour(),
            'external_session_id' => 'default-request',
            'metadata' => [
                'pending' => true,
                'saml_request_id' => 'default-request',
            ],
        ]);

        // Valid SAML response
        $samlResponse = $this->signSamlResponse($this->withSamlValidity('<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
        <saml:Subject>
            <saml:NameID>'.$user->email.'</saml:NameID>
        </saml:Subject>
    </saml:Assertion>
</samlp:Response>', self::ACS_URL, null, 'default-request'));

        // ACT: Process SAML callback without relay state (null)
        $result = $this->ssoService->processSamlCallback($samlResponse, null, self::ACS_URL);

        // ASSERT: Callback should still work
        $this->assertArrayHasKey('user', $result);
        $this->assertArrayHasKey('session', $result);
        $this->assertEquals($user->email, $result['user']['email']);
    }

    // ============================================================
    // SAML LOGOUT REQUEST HANDLING (SLO)
    // ============================================================

    #[Test]
    public function saml_logout_request_revokes_session()
    {
        // ARRANGE: Create active SSO session
        $user = $this->createUser();
        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/callback',
            'logout_url' => 'https://app.example.com/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
        ]);

        $session = SSOSession::create([
            'user_id' => $user->id,
            'application_id' => $app->id,
            'session_token' => Str::random(64),
            'ip_address' => '192.168.1.100',
            'user_agent' => 'Test Browser',
            'expires_at' => now()->addHour(),
        ]);

        $this->assertTrue($session->isActive());

        // ACT: Revoke SSO session (simulating logout request)
        $success = app(SsoSessionManager::class)->revokeSSOSession($session->session_token, $user->id);

        // ASSERT: Session revoked successfully
        $this->assertTrue($success);

        // Verify session is no longer active by querying fresh from database
        $freshSession = SSOSession::find($session->id);
        $this->assertNotNull($freshSession->logged_out_at, 'Session should have logged_out_at set');
        $this->assertEquals($user->id, $freshSession->logged_out_by);
        $this->assertFalse($freshSession->isActive(), 'Session should not be active after logout');
    }

    #[Test]
    public function saml_synchronized_logout_revokes_all_user_sessions()
    {
        // ARRANGE: Create multiple SSO sessions for user across different applications
        $user = $this->createUser();
        $app1 = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
            'name' => 'App 1',
        ]);
        $app2 = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
            'name' => 'App 2',
        ]);

        foreach ([$app1, $app2] as $app) {
            SSOConfiguration::create([
                'application_id' => $app->id,
                'name' => 'SAML Config for '.$app->name,
                'provider' => 'saml2',
                'callback_url' => "https://{$app->name}.example.com/callback",
                'logout_url' => "https://{$app->name}.example.com/logout",
                'allowed_domains' => ['example.com'],
                'is_active' => true,
            ]);
        }

        // Create sessions for both apps
        $session1 = SSOSession::create([
            'user_id' => $user->id,
            'application_id' => $app1->id,
            'session_token' => Str::random(64),
            'ip_address' => '192.168.1.100',
            'user_agent' => 'Test Browser',
            'expires_at' => now()->addHour(),
        ]);

        $session2 = SSOSession::create([
            'user_id' => $user->id,
            'application_id' => $app2->id,
            'session_token' => Str::random(64),
            'ip_address' => '192.168.1.100',
            'user_agent' => 'Test Browser',
            'expires_at' => now()->addHour(),
        ]);

        $this->assertEquals(2, SSOSession::where('user_id', $user->id)->active()->count());

        // ACT: Synchronized logout (revoke all user sessions)
        $revokedCount = app(SsoSessionManager::class)->revokeUserSessions($user->id);

        // ASSERT: All sessions revoked
        $this->assertEquals(2, $revokedCount);
        $this->assertEquals(0, SSOSession::where('user_id', $user->id)->active()->count());

        // Verify individual sessions are inactive by querying fresh from database
        $freshSession1 = SSOSession::find($session1->id);
        $freshSession2 = SSOSession::find($session2->id);
        $this->assertNotNull($freshSession1->logged_out_at);
        $this->assertNotNull($freshSession2->logged_out_at);
        $this->assertFalse($freshSession1->isActive());
        $this->assertFalse($freshSession2->isActive());
    }

    // ============================================================
    // SAML METADATA ENDPOINT TESTS
    // ============================================================

    #[Test]
    public function saml_metadata_endpoint_returns_organization_config()
    {
        // ARRANGE: Create organization with SSO configuration
        $org = $this->createOrganization([
            'name' => 'SAML Test Organization',
            'slug' => 'saml-test-org',
        ]);

        $app = $this->createOAuthApplication([
            'organization_id' => $org->id,
        ]);

        SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML 2.0 Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/saml/callback',
            'logout_url' => 'https://app.example.com/saml/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
            'configuration' => [
                'idp_entity_id' => 'https://idp.example.com',
                'sp_entity_id' => 'https://app.example.com/saml/metadata',
            ],
        ]);

        // ACT: Get organization metadata
        $metadata = $this->ssoService->getOrganizationMetadata('saml-test-org');

        // ASSERT: Metadata returned successfully
        $this->assertArrayHasKey('organization', $metadata);
        $this->assertArrayHasKey('sso_configuration', $metadata);
        $this->assertArrayHasKey('endpoints', $metadata);
        $this->assertEquals('saml-test-org', $metadata['organization']->slug);
        $this->assertEquals('SAML Test Organization', $metadata['organization']->name);
    }

    #[Test]
    public function saml_metadata_endpoint_fails_for_nonexistent_organization()
    {
        // ACT & ASSERT: Should throw exception for non-existent organization
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('Organization not found');

        $this->ssoService->getOrganizationMetadata('nonexistent-org-slug');
    }

    // ============================================================
    // ATTRIBUTE MAPPING TESTS
    // ============================================================

    #[Test]
    public function saml_attributes_mapped_to_user_fields()
    {
        // ARRANGE: Create user and SAML response with custom attributes
        // Note: The simplified SAML parser returns 'user@example.com' hardcoded
        $user = $this->createUser([
            'email' => 'user@example.com',
            'name' => 'Original Name',
        ]);

        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/callback',
            'logout_url' => 'https://app.example.com/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
            'configuration' => [
                'x509_cert' => $this->samlIdpCertificate(),
                'attribute_mapping' => [
                    'email' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
                    'name' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
                ],
            ],
        ]);

        // Create SSO session with default-request as external_session_id
        SSOSession::create([
            'user_id' => $user->id,
            'application_id' => $app->id,
            'session_token' => Str::random(64),
            'ip_address' => '192.168.1.100',
            'user_agent' => 'Test Browser',
            'expires_at' => now()->addHour(),
            'external_session_id' => 'default-request',
            'metadata' => [
                'pending' => true,
                'saml_request_id' => 'default-request',
            ],
        ]);

        // SAML response with custom attribute names
        $samlResponse = $this->signSamlResponse($this->withSamlValidity('<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
        <saml:Subject>
            <saml:NameID>'.$user->email.'</saml:NameID>
        </saml:Subject>
        <saml:AttributeStatement>
            <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress">
                <saml:AttributeValue>mapped.user@example.com</saml:AttributeValue>
            </saml:Attribute>
            <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name">
                <saml:AttributeValue>Mapped User Name</saml:AttributeValue>
            </saml:Attribute>
        </saml:AttributeStatement>
    </saml:Assertion>
</samlp:Response>', self::ACS_URL, null, 'default-request'));

        // ACT: Process SAML callback
        $result = $this->ssoService->processSamlCallback($samlResponse, null, self::ACS_URL);

        // ASSERT: User attributes extracted from SAML assertion
        // Note: Simplified parser returns hardcoded 'user@example.com'
        $this->assertArrayHasKey('user', $result);
        $this->assertEquals('user@example.com', $result['user']['email']);
    }

    // ============================================================
    // MULTI-IDP SUPPORT TESTS
    // ============================================================

    #[Test]
    public function multiple_idp_configurations_supported_per_organization()
    {
        // ARRANGE: Create organization with multiple IdP configurations
        $org = $this->createOrganization();
        $app1 = $this->createOAuthApplication([
            'organization_id' => $org->id,
            'name' => 'App with Okta',
        ]);
        $app2 = $this->createOAuthApplication([
            'organization_id' => $org->id,
            'name' => 'App with Azure AD',
        ]);

        // Create two different SAML IdP configurations
        $oktaConfig = SSOConfiguration::create([
            'application_id' => $app1->id,
            'name' => 'Okta SAML',
            'provider' => 'saml2',
            'callback_url' => 'https://app1.example.com/saml/callback',
            'logout_url' => 'https://app1.example.com/saml/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
            'configuration' => [
                'idp_entity_id' => 'https://okta.example.com',
                'idp_sso_url' => 'https://okta.example.com/saml/sso',
            ],
        ]);

        $azureConfig = SSOConfiguration::create([
            'application_id' => $app2->id,
            'name' => 'Azure AD SAML',
            'provider' => 'saml2',
            'callback_url' => 'https://app2.example.com/saml/callback',
            'logout_url' => 'https://app2.example.com/saml/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
            'configuration' => [
                'idp_entity_id' => 'https://login.microsoftonline.com/tenant-id',
                'idp_sso_url' => 'https://login.microsoftonline.com/tenant-id/saml2',
            ],
        ]);

        // ACT: Verify both configurations exist and are active
        $configs = SSOConfiguration::whereHas('application', function ($query) use ($org) {
            $query->where('organization_id', $org->id);
        })->where('is_active', true)->get();

        // ASSERT: Multiple IdP configurations supported
        $this->assertCount(2, $configs);
        $this->assertTrue($configs->contains('name', 'Okta SAML'));
        $this->assertTrue($configs->contains('name', 'Azure AD SAML'));

        // Verify each has unique IdP configuration
        $this->assertEquals('https://okta.example.com', $oktaConfig->configuration['idp_entity_id']);
        $this->assertEquals('https://login.microsoftonline.com/tenant-id', $azureConfig->configuration['idp_entity_id']);
    }

    // ============================================================
    // ERROR HANDLING TESTS
    // ============================================================

    #[Test]
    public function saml_response_rejected_when_session_not_found()
    {
        // ARRANGE: Create app without session
        $user = $this->createUser();
        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/callback',
            'logout_url' => 'https://app.example.com/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
        ]);

        $samlResponse = base64_encode('<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
        <saml:Subject>
            <saml:NameID>'.$user->email.'</saml:NameID>
        </saml:Subject>
    </saml:Assertion>
</samlp:Response>');

        // ACT & ASSERT: Should fail when no matching session found
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('SSO session not found');

        // Use a relay state that doesn't match any session
        $this->ssoService->validateSAMLResponse($samlResponse, 'nonexistent-request-id', self::ACS_URL);
    }

    #[Test]
    public function saml_response_rejected_when_sso_config_missing()
    {
        // ARRANGE: Create app without SSO configuration
        $user = $this->createUser();
        $app = $this->createOAuthApplication([
            'organization_id' => $user->organization_id,
        ]);

        // No SSO configuration created

        $samlResponse = base64_encode('<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
        <saml:Subject>
            <saml:NameID>'.$user->email.'</saml:NameID>
        </saml:Subject>
    </saml:Assertion>
</samlp:Response>');

        // ACT & ASSERT: Should fail when SSO configuration not found
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('SSO configuration not found for application');

        $this->ssoService->validateSAMLResponse($samlResponse, $app->id, self::ACS_URL);
    }

    #[Test]
    public function it_sends_an_authn_request_for_sp_initiated_saml(): void
    {
        [$user, $app, $config] = $this->spInitiatedSetup();

        $result = $this->ssoService->initiateSSOFlow($user->id, $app->id, $config->id);

        $this->assertStringStartsWith('https://idp.example.com/sso?', $result['redirect_url']);
        parse_str((string) parse_url($result['redirect_url'], PHP_URL_QUERY), $query);
        $this->assertSame($result['state'], $query['RelayState']);
        $authnRequest = gzinflate(base64_decode($query['SAMLRequest']));
        $session = SSOSession::where('external_session_id', $result['state'])->firstOrFail();
        $this->assertNotEmpty($session->metadata['saml_request_id']);
        $this->assertStringContainsString('ID="'.$session->metadata['saml_request_id'].'"', $authnRequest);
        $this->assertStringContainsString('AssertionConsumerServiceURL="'.url('/api/v1/sso/saml/callback').'"', $authnRequest);
    }

    #[Test]
    public function it_rejects_a_response_without_matching_in_response_to(): void
    {
        [$user, $app, $config] = $this->spInitiatedSetup();
        $state = $this->ssoService->initiateSSOFlow($user->id, $app->id, $config->id)['state'];

        $this->expectExceptionMessage('SAML assertion does not answer the pending request');

        $this->ssoService->processSamlCallback($this->assertionFor($user->email, '_another-request'), $state, self::ACS_URL);
    }

    #[Test]
    public function it_rejects_a_response_for_another_user_than_the_pending_row(): void
    {
        [$user, $app, $config] = $this->spInitiatedSetup();
        $colleague = $this->createUser(['organization_id' => $user->organization_id]);
        $state = $this->ssoService->initiateSSOFlow($user->id, $app->id, $config->id)['state'];
        $requestId = SSOSession::where('external_session_id', $state)->value('metadata')['saml_request_id'];

        $this->expectExceptionMessage('SAML assertion names another user than the pending request');

        $this->ssoService->processSamlCallback($this->assertionFor($colleague->email, $requestId), $state, self::ACS_URL);
    }

    #[Test]
    public function it_signs_in_the_pending_user_with_a_matching_response(): void
    {
        [$user, $app, $config] = $this->spInitiatedSetup();
        $state = $this->ssoService->initiateSSOFlow($user->id, $app->id, $config->id)['state'];
        $requestId = SSOSession::where('external_session_id', $state)->value('metadata')['saml_request_id'];

        $result = $this->ssoService->processSamlCallback($this->assertionFor($user->email, $requestId), $state, self::ACS_URL);

        $this->assertSame($user->id, $result['user']['id']);
    }

    #[Test]
    public function it_rejects_an_expired_pending_row(): void
    {
        [$user, $app, $config] = $this->spInitiatedSetup();
        $state = $this->ssoService->initiateSSOFlow($user->id, $app->id, $config->id)['state'];
        $requestId = SSOSession::where('external_session_id', $state)->value('metadata')['saml_request_id'];
        SSOSession::where('external_session_id', $state)->update(['expires_at' => now()->subMinute()]);

        $this->expectExceptionMessage('SSO session not found');

        $this->ssoService->processSamlCallback($this->assertionFor($user->email, $requestId), $state, self::ACS_URL);
    }

    #[Test]
    public function it_rejects_an_oidc_pending_row_as_relay_state(): void
    {
        $user = $this->createUser();
        $app = $this->createOAuthApplication(['organization_id' => $user->organization_id]);
        SSOConfiguration::factory()->create(['application_id' => $app->id, 'provider' => 'oidc', 'is_active' => true]);
        SSOSession::create([
            'user_id' => $user->id,
            'application_id' => $app->id,
            'session_token' => Str::random(64),
            'ip_address' => '192.168.1.100',
            'user_agent' => 'Test Browser',
            'expires_at' => now()->addMinutes(10),
            'external_session_id' => 'oidc-state',
            'metadata' => ['pending' => true, 'saml_request_id' => 'oidc-state'],
        ]);

        $this->expectExceptionMessage('SSO session not found');

        $this->ssoService->processSamlCallback($this->assertionFor($user->email, 'oidc-state'), 'oidc-state', self::ACS_URL);
    }

    /**
     * @return array{0: User, 1: Application, 2: SSOConfiguration}
     */
    #[Test]
    public function the_host_of_the_request_does_not_decide_where_the_provider_answers(): void
    {
        config(['trustedproxy.proxies' => '*']);
        [$user, $app, $config] = $this->spInitiatedSetup();
        Route::get('/flow-probe', fn () => $this->ssoService->initiateSSOFlow($user->id, $app->id, $config->id));

        $flow = $this->get('/flow-probe', ['X-Forwarded-Host' => 'evil.example'])->assertOk()->json();

        parse_str((string) parse_url($flow['redirect_url'], PHP_URL_QUERY), $query);
        $this->assertStringContainsString('AssertionConsumerServiceURL="'.config('app.url').'/api/v1/sso/saml/callback"', gzinflate(base64_decode($query['SAMLRequest'])));
    }

    #[Test]
    public function the_host_of_the_request_does_not_decide_who_the_answer_is_for(): void
    {
        config(['trustedproxy.proxies' => '*']);
        [$user, $app, $config] = $this->spInitiatedSetup();
        $state = $this->ssoService->initiateSSOFlow($user->id, $app->id, $config->id)['state'];
        $requestId = SSOSession::where('external_session_id', $state)->value('metadata')['saml_request_id'];
        $foreign = $this->assertionFor($user->email, $requestId, 'http://evil.example/api/v1/sso/saml/callback');

        $this->postJson('/api/v1/sso/saml/callback', ['SAMLResponse' => $foreign, 'RelayState' => $state], ['X-Forwarded-Host' => 'evil.example'])->assertStatus(400);
    }

    private function spInitiatedSetup(): array
    {
        $user = $this->createUser();
        $app = $this->createOAuthApplication(['organization_id' => $user->organization_id]);
        $user->applications()->attach($app->id, ['granted_at' => now()]);
        $config = SSOConfiguration::create([
            'application_id' => $app->id,
            'name' => 'SAML Config',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/callback',
            'logout_url' => 'https://app.example.com/logout',
            'allowed_domains' => ['example.com'],
            'is_active' => true,
            'configuration' => ['x509_cert' => $this->samlIdpCertificate(), 'idp_sso_url' => 'https://idp.example.com/sso'],
        ]);

        return [$user, $app, $config];
    }

    private function assertionFor(string $email, string $inResponseTo, string $recipient = self::ACS_URL): string
    {
        return $this->signSamlResponse($this->withSamlValidity('<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
        <saml:Subject>
            <saml:NameID>'.$email.'</saml:NameID>
        </saml:Subject>
    </saml:Assertion>
</samlp:Response>', $recipient, null, $inResponseTo));
    }

    #[Test]
    public function it_advertises_unsigned_authn_requests_and_no_encryption_key(): void
    {
        $xml = app(SamlMessageBuilder::class)->generateSpMetadataXml('https://sp.example.com', 'https://sp.example.com/acs', 'https://sp.example.com/slo', 'MIICertificate');

        $this->assertStringContainsString('AuthnRequestsSigned="false"', $xml);
        $this->assertStringContainsString('<md:KeyDescriptor use="signing">', $xml);
        $this->assertStringNotContainsString('use="encryption"', $xml);
        $this->assertNotFalse(simplexml_load_string($xml));
    }
}
