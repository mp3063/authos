<?php

namespace Tests\Integration\Enterprise;

use App\Models\LdapConfiguration;
use App\Services\LdapAuthService;
use Mockery\MockInterface;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class LdapSyncResultTest extends IntegrationTestCase
{
    #[Test]
    public function it_reports_how_many_users_failed(): void
    {
        $owner = $this->createApiOrganizationOwner();
        LdapConfiguration::factory()->create(['organization_id' => $owner->organization_id, 'is_active' => true]);
        $this->mock(LdapAuthService::class, fn (MockInterface $mock) => $mock->shouldReceive('syncUsers')
            ->andReturn(['created' => 2, 'updated' => 1, 'skipped' => 0, 'errors' => 4, 'total' => 7]));

        $this->actingAsApiUserWithToken($owner)->postJson('/api/v1/enterprise/ldap/sync')
            ->assertOk()
            ->assertJsonPath('data.sync_results', ['created' => 2, 'updated' => 1, 'skipped' => 0, 'failed' => 4]);
    }
}
