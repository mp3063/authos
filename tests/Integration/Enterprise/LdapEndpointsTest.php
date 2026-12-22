<?php

namespace Tests\Integration\Enterprise;

use App\Models\LdapConfiguration;
use App\Models\User;
use App\Services\LdapAuthService;
use Mockery\MockInterface;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class LdapEndpointsTest extends IntegrationTestCase
{
    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();

        $organization = $this->createOrganization(['settings' => ['enterprise_features' => ['ldap_enabled' => true]]]);
        $this->owner = $this->createApiOrganizationOwner(['organization_id' => $organization->id]);
        $this->actingAsApiUserWithToken($this->owner);
    }

    #[Test]
    public function it_reports_the_result_of_a_connection_test(): void
    {
        $this->mock(LdapAuthService::class, fn (MockInterface $mock) => $mock->shouldReceive('testConnection')
            ->withArgs(fn (LdapConfiguration $config): bool => $config->organization_id === $this->owner->organization_id && $config->host === 'ldap.example.com')
            ->andReturn(['success' => true, 'message' => 'Connected', 'user_count' => 3]));

        $this->postJson('/api/v1/enterprise/ldap/test', [
            'host' => 'ldap.example.com',
            'port' => 389,
            'base_dn' => 'dc=example,dc=com',
            'username' => 'cn=admin,dc=example,dc=com',
            'password' => 'ldap-pass',
        ])->assertOk()->assertJsonPath('data', ['connection_status' => 'success', 'message' => 'Connected', 'user_count' => 3]);
    }

    #[Test]
    public function it_lists_the_users_of_the_directory(): void
    {
        LdapConfiguration::factory()->create(['organization_id' => $this->owner->organization_id, 'is_active' => true]);
        $users = [['dn' => 'uid=ann,dc=example,dc=com', 'email' => 'ann@example.com', 'name' => 'Ann']];
        $this->mock(LdapAuthService::class, fn (MockInterface $mock) => $mock->shouldReceive('getUsersFromLdap')->andReturn($users));

        $this->getJson('/api/v1/enterprise/ldap/users?limit=5')->assertOk()->assertJsonPath('data', $users);
    }
}
