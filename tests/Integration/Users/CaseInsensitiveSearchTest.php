<?php

namespace Tests\Integration\Users;

use App\Models\Application;
use App\Models\CustomRole;
use App\Models\User;
use App\Models\Webhook;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class CaseInsensitiveSearchTest extends IntegrationTestCase
{
    #[Test]
    public function it_finds_records_in_any_case(): void
    {
        $owner = $this->createApiOrganizationOwner();
        $id = $owner->organization_id;
        $owner->organization->update(['name' => 'Zebra Holding']);
        User::factory()->create(['organization_id' => $id, 'name' => 'Zebra Person', 'email' => 'quagga@example.com']);
        Application::factory()->create(['organization_id' => $id, 'name' => 'Zebra App']);
        CustomRole::factory()->create(['organization_id' => $id, 'name' => 'Zebra Role']);
        Webhook::factory()->create(['organization_id' => $id, 'name' => 'Zebra Hook']);
        $this->actingAsApiUserWithToken($owner);

        $uris = [
            '/api/v1/users?search=zebra',
            '/api/v1/users?search=QUAGGA',
            '/api/v1/applications?search=zebra',
            '/api/v1/organizations?search=zebra',
            "/api/v1/organizations/{$id}/users?search=zebra",
            "/api/v1/organizations/{$id}/applications?search=zebra",
            "/api/v1/organizations/{$id}/custom-roles?search=zebra",
            '/api/v1/webhooks?search=zebra',
        ];

        foreach ($uris as $uri) {
            $this->assertCount(1, $this->getJson($uri)->assertOk()->json('data'), $uri);
        }
    }
}
