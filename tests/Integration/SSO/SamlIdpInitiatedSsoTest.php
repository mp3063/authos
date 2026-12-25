<?php

namespace Tests\Integration\SSO;

use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\SSOConfiguration;
use App\Models\SSOSession;
use App\Models\User;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Log;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class SamlIdpInitiatedSsoTest extends IntegrationTestCase
{
    use SignsSamlResponses;

    private const IDP_ENTITY_ID = 'https://idp.example.com';

    private const SP_ENTITY_ID = 'https://authos.example.com/saml/sp';

    private array $logged = [];

    protected function setUp(): void
    {
        parent::setUp();

        Log::listen(fn (MessageLogged $event) => $this->logged[] = $event);
    }

    #[Test]
    public function it_creates_a_session_for_an_assertion_signed_by_the_configured_idp(): void
    {
        $user = $this->createUser();
        $application = $this->createSamlApplication($user, $this->samlIdpCertificate());

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email)),
        ]);

        $response->assertOk()
            ->assertJsonPath('user.id', $user->id)
            ->assertJsonPath('application.id', $application->id);
        $this->assertDatabaseHas('sso_sessions', ['user_id' => $user->id, 'application_id' => $application->id]);
    }

    #[Test]
    public function it_rejects_an_unsolicited_response_when_idp_initiated_is_off(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate(), allowIdpInitiated: false);

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email)),
        ]);

        $this->assertRejectedBecause($response, 'IdP-initiated SAML is not enabled for this configuration');
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_accepts_an_unsolicited_response_when_idp_initiated_is_on(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate(), allowIdpInitiated: true);

        $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email)),
        ])->assertOk();
    }

    #[Test]
    public function it_keeps_idp_initiated_sign_in_for_configurations_that_existed_before_the_setting(): void
    {
        $user = $this->createUser();
        $application = $this->createSamlApplication($user, $this->samlIdpCertificate());
        $application->ssoConfiguration->update(['settings' => ['name_id_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress']]);

        (require database_path('migrations/2026_12_20_204442_set_allow_idp_initiated_on_existing_saml_configurations.php'))->up();

        $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email)),
        ])->assertOk();
    }

    #[Test]
    public function it_refuses_a_deactivated_user(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate());
        $user->update(['is_active' => false]);

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email)),
        ]);

        $this->assertRejectedBecause($response, 'User is deactivated');
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_refuses_a_member_of_a_deactivated_organization(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate());
        $user->organization->update(['is_active' => false]);

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email)),
        ]);

        $this->assertRejectedBecause($response, 'User is deactivated');
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_rejects_an_unsigned_assertion_with_400(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate());

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => base64_encode($this->responseXml($user->email)),
        ]);

        $this->assertRejectedBecause($response, 'SAML response is not signed');
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_rejects_an_assertion_signed_by_another_key_with_400(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate());

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponseWithUntrustedKey($this->responseXml($user->email)),
        ]);

        $response->assertBadRequest();
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_rejects_any_assertion_when_the_idp_has_no_certificate_with_400(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, null);

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email)),
        ]);

        $this->assertRejectedBecause($response, 'No IdP certificate configured for SAML signature validation');
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $user->id]);
    }

    #[Test]
    public function sp_initiated_callback_rejects_an_unsigned_assertion_with_400(): void
    {
        $user = $this->createUser();
        $application = $this->createSamlApplication($user, $this->samlIdpCertificate());
        $pendingSession = SSOSession::factory()->forUser($user)->create([
            'application_id' => $application->id,
            'metadata' => ['pending' => true, 'saml_request_id' => 'request-1'],
        ]);

        $response = $this->postJson('/api/v1/sso/saml/callback', [
            'SAMLResponse' => base64_encode($this->spInitiatedResponseXml($user->email)),
            'RelayState' => 'request-1',
        ]);

        $this->assertRejectedBecause($response, 'SAML response is not signed');
        $this->assertModelMissing($pendingSession);
        $this->assertDatabaseCount('sso_sessions', 0);
    }

    #[Test]
    public function it_ignores_a_forged_subject_injected_into_the_unsigned_signature_key_info(): void
    {
        $signer = $this->createUser();
        $victim = $this->createUser(['organization_id' => $signer->organization_id]);
        $this->createSamlApplication($signer, $this->samlIdpCertificate());
        $signed = base64_decode($this->signSamlResponse($this->responseXml($signer->email)));
        $forgedSubject = '<ds:KeyInfo><saml:Subject><saml:NameID>'.$victim->email.'</saml:NameID></saml:Subject></ds:KeyInfo>';
        $injected = str_replace('</ds:SignatureValue>', '</ds:SignatureValue>'.$forgedSubject, $signed);

        $response = $this->postJson('/api/v1/sso/saml/acs', ['SAMLResponse' => base64_encode($injected)]);

        $response->assertOk()->assertJsonPath('user.id', $signer->id);
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $victim->id]);
    }

    #[Test]
    public function it_does_not_log_in_a_user_from_another_organization_with_404(): void
    {
        $owner = $this->createUser();
        $this->createSamlApplication($owner, $this->samlIdpCertificate());
        $outsider = $this->createUser();

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($outsider->email)),
        ]);

        $response->assertNotFound()->assertExactJson(['success' => false, 'message' => 'User not found for SAML assertion']);
        $this->assertContainsEquals(
            ['warning', 'SAML authentication rejected', ['reason' => 'User not found for SAML assertion', 'email' => $outsider->email]],
            array_map(fn (MessageLogged $event) => [$event->level, $event->message, $event->context], $this->logged)
        );
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $outsider->id]);
    }

    #[Test]
    public function sp_initiated_callback_rejects_an_assertion_for_another_user_than_the_pending_owner(): void
    {
        $initiator = $this->createUser();
        $assertedUser = $this->createUser(['organization_id' => $initiator->organization_id]);
        $application = $this->createSamlApplication($initiator, $this->samlIdpCertificate());
        SSOSession::factory()->forUser($initiator)->create([
            'application_id' => $application->id,
            'metadata' => ['pending' => true, 'saml_request_id' => 'request-1'],
        ]);

        $response = $this->postJson('/api/v1/sso/saml/callback', [
            'SAMLResponse' => $this->signSamlResponse($this->spInitiatedResponseXml($assertedUser->email)),
            'RelayState' => 'request-1',
        ]);

        $this->assertRejectedBecause($response, 'SAML assertion names another user than the pending request');
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $assertedUser->id]);
    }

    #[Test]
    public function sp_initiated_callback_rejects_a_user_from_another_organization_with_400(): void
    {
        $initiator = $this->createUser();
        $application = $this->createSamlApplication($initiator, $this->samlIdpCertificate());
        $outsider = $this->createUser();
        SSOSession::factory()->forUser($initiator)->create([
            'application_id' => $application->id,
            'metadata' => ['pending' => true, 'saml_request_id' => 'request-1'],
        ]);

        $response = $this->postJson('/api/v1/sso/saml/callback', [
            'SAMLResponse' => $this->signSamlResponse($this->spInitiatedResponseXml($outsider->email)),
            'RelayState' => 'request-1',
        ]);

        $this->assertRejectedBecause($response, 'User not found: '.$outsider->email);
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $outsider->id]);
    }

    #[Test]
    public function it_uses_the_configuration_whose_certificate_verifies_when_organizations_share_an_issuer(): void
    {
        $shadowingOwner = $this->createUser();
        $this->createSamlApplication($shadowingOwner, $this->samlUntrustedCertificate());
        $user = $this->createUser();
        $application = $this->createSamlApplication($user, $this->samlIdpCertificate());

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email)),
        ]);

        $response->assertOk()
            ->assertJsonPath('user.id', $user->id)
            ->assertJsonPath('application.id', $application->id);
    }

    #[Test]
    public function it_rejects_an_assertion_for_another_audience_with_400(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate());

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email, ['audience' => 'https://other-sp.example.com'])),
        ]);

        $this->assertRejectedBecause($response, 'SAML assertion audience does not match this service provider');
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_rejects_an_assertion_without_conditions_with_400(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate());

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email, ['conditions' => false])),
        ]);

        $this->assertRejectedBecause($response, 'SAML assertion has no validity period');
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_rejects_an_assertion_issued_for_another_recipient_with_400(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate());

        $response = $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email, ['recipient' => 'https://other-sp.example.com/acs'])),
        ]);

        $this->assertRejectedBecause($response, 'SAML assertion recipient does not match this endpoint');
        $this->assertDatabaseMissing('sso_sessions', ['user_id' => $user->id]);
    }

    #[Test]
    public function it_rejects_a_replayed_assertion_with_400(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate());
        $samlResponse = $this->signSamlResponse($this->responseXml($user->email));

        $this->postJson('/api/v1/sso/saml/acs', ['SAMLResponse' => $samlResponse])->assertOk();
        $replay = $this->postJson('/api/v1/sso/saml/acs', ['SAMLResponse' => $samlResponse]);

        $this->assertRejectedBecause($replay, 'SAML assertion has already been used');
        $this->assertDatabaseCount('sso_sessions', 1);
    }

    #[Test]
    public function sp_initiated_callback_rejects_an_assertion_for_another_request_with_400(): void
    {
        $user = $this->createUser();
        $application = $this->createSamlApplication($user, $this->samlIdpCertificate());
        SSOSession::factory()->forUser($user)->create([
            'application_id' => $application->id,
            'metadata' => ['pending' => true, 'saml_request_id' => 'request-1'],
        ]);

        $response = $this->postJson('/api/v1/sso/saml/callback', [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email, [
                'recipient' => url('/api/v1/sso/saml/callback'),
                'in_response_to' => 'request-2',
            ])),
            'RelayState' => 'request-1',
        ]);

        $this->assertRejectedBecause($response, 'SAML assertion does not answer the pending request');
    }

    private function createSamlApplication(User $user, ?string $certificate, bool $allowIdpInitiated = true): Application
    {
        $application = $this->createOAuthApplication(['organization_id' => $user->organization_id]);

        SSOConfiguration::create([
            'application_id' => $application->id,
            'name' => 'SAML IdP',
            'provider' => 'saml2',
            'callback_url' => 'https://app.example.com/saml/callback',
            'logout_url' => 'https://app.example.com/saml/logout',
            'allowed_domains' => ['example.com'],
            'session_lifetime' => 3600,
            'is_active' => true,
            'settings' => ['allow_idp_initiated' => $allowIdpInitiated],
            'configuration' => [
                'idp_entity_id' => self::IDP_ENTITY_ID,
                'sp_entity_id' => self::SP_ENTITY_ID,
                'x509_cert' => $certificate,
            ],
        ]);

        return $application;
    }

    /**
     * @param  array{audience?: string, recipient?: string, in_response_to?: ?string, conditions?: bool}  $options
     */
    #[Test]
    public function the_host_of_the_request_does_not_decide_who_an_assertion_is_for(): void
    {
        config(['trustedproxy.proxies' => '*']);
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate(), allowIdpInitiated: true);
        $foreign = $this->signSamlResponse($this->responseXml($user->email, ['recipient' => 'http://evil.example/api/v1/sso/saml/acs']));
        $ours = $this->signSamlResponse($this->responseXml($user->email));
        $forged = ['X-Forwarded-Host' => 'evil.example'];

        $this->assertRejectedBecause($this->postJson('/api/v1/sso/saml/acs', ['SAMLResponse' => $foreign], $forged), 'SAML assertion recipient does not match this endpoint');
        $this->postJson('/api/v1/sso/saml/acs', ['SAMLResponse' => $ours], $forged)->assertOk();
    }

    private function responseXml(string $email, array $options = []): string
    {
        $options += [
            'audience' => self::SP_ENTITY_ID,
            'recipient' => url('/api/v1/sso/saml/acs'),
            'in_response_to' => null,
            'conditions' => true,
        ];
        $notOnOrAfter = gmdate('Y-m-d\TH:i:s\Z', time() + 300);
        $inResponseTo = $options['in_response_to'] ? ' InResponseTo="'.$options['in_response_to'].'"' : '';
        $conditions = $options['conditions']
            ? '<saml:Conditions NotOnOrAfter="'.$notOnOrAfter.'"><saml:AudienceRestriction><saml:Audience>'.$options['audience'].'</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
            : '';

        return '<?xml version="1.0"?>'
            .'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="response-1" Version="2.0">'
            .'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="assertion-1" Version="2.0">'
            .'<saml:Issuer>'.self::IDP_ENTITY_ID.'</saml:Issuer>'
            .'<saml:Subject><saml:NameID>'.$email.'</saml:NameID>'
            .'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            .'<saml:SubjectConfirmationData Recipient="'.$options['recipient'].'" NotOnOrAfter="'.$notOnOrAfter.'"'.$inResponseTo.'/>'
            .'</saml:SubjectConfirmation></saml:Subject>'
            .$conditions
            .'</saml:Assertion>'
            .'</samlp:Response>';
    }

    private function spInitiatedResponseXml(string $email): string
    {
        return $this->responseXml($email, [
            'recipient' => url('/api/v1/sso/saml/callback'),
            'in_response_to' => 'request-1',
        ]);
    }

    private function assertRejectedBecause(TestResponse $response, string $reason): void
    {
        $response->assertBadRequest()->assertExactJson(['success' => false, 'message' => 'SAML authentication failed']);
        $this->assertContainsEquals(['warning', 'SAML authentication rejected', ['reason' => $reason]], array_map(fn (MessageLogged $event) => [$event->level, $event->message, $event->context], $this->logged));
    }

    #[Test]
    public function it_uses_the_first_of_several_email_values_on_both_sign_in_paths(): void
    {
        $user = $this->createUser();
        $application = $this->createSamlApplication($user, $this->samlIdpCertificate());
        $aliases = '<saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>'.$user->email.'</saml:AttributeValue><saml:AttributeValue>alias@example.com</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>';
        SSOSession::factory()->forUser($user)->create([
            'application_id' => $application->id,
            'metadata' => ['pending' => true, 'saml_request_id' => 'request-1'],
        ]);

        $this->postJson('/api/v1/sso/saml/acs', [
            'SAMLResponse' => $this->signSamlResponse(str_replace('</saml:Assertion>', $aliases, $this->responseXml('persistent-name-id'))),
        ])->assertOk()->assertJsonPath('user.id', $user->id);
        $this->postJson('/api/v1/sso/saml/callback', [
            'SAMLResponse' => $this->signSamlResponse(str_replace(['</saml:Assertion>', 'assertion-1'], [$aliases, 'assertion-2'], $this->spInitiatedResponseXml('persistent-name-id'))),
            'RelayState' => 'request-1',
        ])->assertOk()->assertJsonPath('user.id', $user->id);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string, string}>
     */
    public static function refusals(): array
    {
        $audience = 'SAML assertion audience does not match this service provider';

        return [
            'idp-initiated, wrong audience' => ['acs', ['audience' => 'https://other-sp.example.com'], 'sso_callback_failed', $audience],
            'sp-initiated, wrong audience' => ['callback', ['audience' => 'https://other-sp.example.com'], 'sso_callback_failed', $audience],
            'sp-initiated, another request' => ['callback', ['in_response_to' => 'request-2'], 'sso_callback_failed', 'SAML assertion does not answer the pending request'],
            'idp-initiated, deactivated' => ['acs', ['is_active' => false], 'sso_login_failed', 'account_inactive'],
        ];
    }

    /**
     * @param  array<string, mixed>  $options
     */
    #[Test]
    #[DataProvider('refusals')]
    public function a_refused_assertion_of_a_known_user_is_logged_once(string $endpoint, array $options, string $event, string $reason): void
    {
        $user = $this->createUser();
        $application = $this->createSamlApplication($user, $this->samlIdpCertificate());
        $this->pendingRequestOf($user, $application);
        $user->update(['is_active' => $options['is_active'] ?? true]);
        $options += ['recipient' => url("/api/v1/sso/saml/{$endpoint}"), 'in_response_to' => $endpoint === 'callback' ? 'request-1' : null];

        $this->postJson("/api/v1/sso/saml/{$endpoint}", [
            'SAMLResponse' => $this->signSamlResponse($this->responseXml($user->email, $options)),
            'RelayState' => 'request-1',
        ])->assertBadRequest();

        $log = AuthenticationLog::where('user_id', $user->id)->sole();
        $this->assertSame([$event, false, $application->id, $reason], [$log->event, $log->success, $log->application_id, $log->metadata['reason']]);
        $this->assertContains($event, AuthenticationLog::FAILED_SIGN_INS);
    }

    #[Test]
    public function an_assertion_for_another_user_is_logged_for_the_user_of_the_request(): void
    {
        $user = $this->createUser();
        $colleague = $this->createUser(['organization_id' => $user->organization_id]);
        $this->pendingRequestOf($user, $this->createSamlApplication($user, $this->samlIdpCertificate()));

        $this->postJson('/api/v1/sso/saml/callback', [
            'SAMLResponse' => $this->signSamlResponse($this->spInitiatedResponseXml($colleague->email)),
            'RelayState' => 'request-1',
        ])->assertBadRequest();

        $this->assertSame([$user->id], AuthenticationLog::pluck('user_id')->all());
    }

    #[Test]
    public function an_assertion_nobody_vouches_for_or_of_an_unknown_person_writes_no_row(): void
    {
        $user = $this->createUser();
        $this->createSamlApplication($user, $this->samlIdpCertificate());

        foreach ([base64_encode($this->responseXml($user->email)), $this->signSamlResponse($this->responseXml('stranger@example.com', ['audience' => 'https://other-sp.example.com']))] as $samlResponse) {
            $this->postJson('/api/v1/sso/saml/acs', ['SAMLResponse' => $samlResponse])->assertBadRequest();
            $this->postJson('/api/v1/sso/saml/callback', ['SAMLResponse' => $samlResponse, 'RelayState' => 'unknown'])->assertBadRequest();
        }

        $this->assertDatabaseEmpty('authentication_logs');
    }

    private function pendingRequestOf(User $user, Application $application): void
    {
        SSOSession::factory()->forUser($user)->create([
            'application_id' => $application->id,
            'metadata' => ['pending' => true, 'saml_request_id' => 'request-1'],
        ]);
    }
}
