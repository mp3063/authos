<?php

namespace Tests\Integration\Security;

use App\Models\SecurityIncident;
use App\Models\User;
use App\Services\Security\SecurityIncidentService;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class IncidentOrganizationTest extends IntegrationTestCase
{
    #[Test]
    public function an_incident_belongs_to_the_organization_of_its_user(): void
    {
        $organization = $this->createOrganization();
        $member = User::factory()->create(['organization_id' => $organization->id]);
        $deleted = User::factory()->create(['organization_id' => $organization->id]);
        $deleted->delete();

        $this->assertSame($organization->id, $this->incident($member->id)->organization_id);
        $this->assertSame($organization->id, $this->incident($deleted->id)->organization_id);
    }

    #[Test]
    public function an_incident_without_an_organization_to_take_has_none(): void
    {
        $this->assertNull($this->incident(null)->organization_id);
        $this->assertNull($this->incident(User::factory()->create(['organization_id' => null])->id)->organization_id);
    }

    #[Test]
    public function the_migration_fills_only_a_missing_organization(): void
    {
        $organization = $this->createOrganization();
        $former = $this->createOrganization();
        $user = User::factory()->create(['organization_id' => $organization->id]);
        $missing = SecurityIncident::factory()->create(['user_id' => $user->id, 'organization_id' => null]);
        $set = SecurityIncident::factory()->create(['user_id' => $user->id, 'organization_id' => $former->id]);
        $anonymous = SecurityIncident::factory()->create(['user_id' => null, 'organization_id' => null]);

        (require glob(database_path('migrations/*_fill_organization_of_security_incidents.php'))[0])->up();

        $this->assertSame($organization->id, $missing->fresh()->organization_id);
        $this->assertSame($former->id, $set->fresh()->organization_id);
        $this->assertNull($anonymous->fresh()->organization_id);
    }

    private function incident(?int $userId): SecurityIncident
    {
        return app(SecurityIncidentService::class)->createIncident([
            'type' => 'unusual_login',
            'severity' => 'medium',
            'ip_address' => '203.0.113.7',
            'user_id' => $userId,
            'description' => 'Sign-in from a new place',
        ])->fresh();
    }
}
