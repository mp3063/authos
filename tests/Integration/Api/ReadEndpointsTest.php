<?php

namespace Tests\Integration\Api;

use App\Models\User;
use App\Models\UserConsent;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ReadEndpointsTest extends IntegrationTestCase
{
    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();

        $this->owner = $this->createApiOrganizationOwner();
        $this->actingAsApiUserWithToken($this->owner);
    }

    #[Test]
    public function it_lists_the_permissions_for_custom_roles(): void
    {
        $data = $this->getJson('/api/v1/config/permissions')->assertOk()->json('data');

        $this->assertContains('users.read', $data['permissions']);
        $this->assertContains('users.read', $data['categories']['User Management']);
    }

    #[Test]
    public function it_lists_the_report_types(): void
    {
        $this->assertSame(['user_activity', 'application_usage', 'security_audit'], array_keys($this->getJson('/api/v1/config/report-types')->assertOk()->json('data')));
    }

    #[Test]
    public function it_lists_only_the_consents_of_the_caller(): void
    {
        foreach ([$this->owner, $this->createApiUser()] as $user) {
            UserConsent::create(['user_id' => $user->id, 'organization_id' => $user->organization_id, 'consent_type' => 'marketing', 'terms_version' => '1.0', 'given_at' => now()]);
        }

        $this->getJson('/api/v1/profile/consents')
            ->assertOk()
            ->assertJsonCount(1, 'data.consents')
            ->assertJsonPath('data.consents.0.consent_type', 'marketing')
            ->assertJsonPath('data.consents.0.is_active', true);
    }

    #[Test]
    public function it_lists_the_roles_of_a_user(): void
    {
        $response = $this->getJson("/api/v1/users/{$this->owner->id}/roles")->assertOk();

        $this->assertStringContainsString('Organization Owner', (string) json_encode($response->json('data')));
    }
}
