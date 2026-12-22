<?php

namespace Tests\Integration\SSO;

use App\Models\SSOConfiguration;
use App\Models\SSOSession;
use App\Models\User;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class SsoClientEndpointsTest extends IntegrationTestCase
{
    private User $owner;

    private SSOConfiguration $configuration;

    protected function setUp(): void
    {
        parent::setUp();

        $this->owner = $this->createApiOrganizationOwner();
        $this->configuration = SSOConfiguration::factory()->create([
            'application_id' => $this->createOAuthApplication(['organization_id' => $this->owner->organization_id])->id,
            'provider' => 'saml2',
            'is_active' => true,
            'configuration' => ['x509_cert' => 'idp-certificate', 'client_secret' => 'hidden-value'],
        ]);
    }

    #[Test]
    public function it_shows_a_client_the_public_part_of_the_configuration(): void
    {
        $response = $this->getJson("/api/v1/sso/configuration/{$this->configuration->application_id}")
            ->assertOk()
            ->assertJsonPath('data.callback_url', $this->configuration->callback_url);

        $this->assertSame(
            ['application_id', 'logout_url', 'callback_url', 'allowed_domains', 'session_lifetime', 'is_active'],
            array_keys($response->json('data')),
        );
    }

    #[Test]
    public function it_exchanges_a_refresh_token_once(): void
    {
        $session = SSOSession::factory()->create(['user_id' => $this->owner->id, 'application_id' => $this->configuration->application_id]);

        $response = $this->postJson('/api/v1/sso/refresh', ['refresh_token' => $session->refresh_token])->assertOk();

        $this->assertNotSame($session->refresh_token, $response->json('data.refresh_token'));
        $this->assertGreaterThan(0, $response->json('data.expires_in'));
        $this->postJson('/api/v1/sso/refresh', ['refresh_token' => $session->refresh_token])->assertStatus(400);
    }

    #[Test]
    public function it_revokes_only_the_sessions_of_the_caller(): void
    {
        SSOSession::factory()->count(2)->create(['user_id' => $this->owner->id, 'application_id' => $this->configuration->application_id]);
        $other = SSOSession::factory()->create(['application_id' => $this->configuration->application_id]);

        $this->actingAsApiUserWithToken($this->owner, ['sso'])
            ->postJson('/api/v1/sso/sessions/revoke')
            ->assertOk()
            ->assertJsonPath('data.revoked_sessions', 2);

        $this->assertTrue(SSOSession::whereKey($other->id)->active()->exists());
        $this->assertFalse(SSOSession::where('user_id', $this->owner->id)->active()->exists());
    }

    #[Test]
    public function it_serves_the_saml_metadata_of_an_organization_as_xml(): void
    {
        $response = $this->get("/api/v1/sso/saml/{$this->owner->organization->slug}/metadata")
            ->assertOk()
            ->assertHeader('Content-Type', 'application/xml');

        $this->assertSame('EntityDescriptor', simplexml_load_string($response->getContent())->getName());
        $response->assertDontSee('hidden-value');
    }

    #[Test]
    public function it_rotates_the_idp_certificate_and_keeps_the_previous_one(): void
    {
        $this->actingAsApiUserWithToken($this->owner, ['sso'])
            ->postJson("/api/v1/sso/saml/certificates/{$this->configuration->id}/rotate", ['new_x509_cert' => 'new-certificate'])
            ->assertOk();

        $stored = $this->configuration->fresh()->configuration;
        $this->assertSame(['new-certificate', 'idp-certificate'], [$stored['x509_cert'], $stored['x509_cert_previous']]);
    }
}
