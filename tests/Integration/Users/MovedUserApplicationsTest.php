<?php

namespace Tests\Integration\Users;

use App\Models\Application;
use App\Models\User;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class MovedUserApplicationsTest extends IntegrationTestCase
{
    private User $owner;

    private User $member;

    private Application $own;

    private Application $foreign;

    protected function setUp(): void
    {
        parent::setUp();

        $previous = $this->createOrganization();
        $this->owner = $this->createApiOrganizationOwner();
        $this->member = User::factory()->create(['organization_id' => $previous->id]);
        $this->foreign = Application::factory()->create(['organization_id' => $previous->id]);
        $this->own = Application::factory()->create(['organization_id' => $this->owner->organization_id]);
        $this->member->applications()->attach([$this->foreign->id, $this->own->id], ['granted_at' => now()]);
        $this->member->update(['organization_id' => $this->owner->organization_id]);
    }

    #[Test]
    public function an_owner_sees_only_the_applications_of_their_organization(): void
    {
        $this->actingAsApiUserWithToken($this->owner);

        $this->assertSame([$this->own->id], $this->applicationIds());
        $user = $this->getJson("/api/v1/users/{$this->member->id}")->assertOk();
        $this->assertSame([$this->own->id], $user->json('data.applications.*.id'));
        $user->assertJsonPath('data.applications_count', 1);
    }

    #[Test]
    public function a_super_admin_sees_all_applications(): void
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        $this->assertEqualsCanonicalizing([$this->own->id, $this->foreign->id], $this->applicationIds());
        $this->assertEqualsCanonicalizing(
            [$this->own->id, $this->foreign->id],
            $this->getJson("/api/v1/users/{$this->member->id}")->assertOk()->json('data.applications.*.id'),
        );
    }

    /**
     * @return array<int, int>
     */
    private function applicationIds(): array
    {
        return $this->getJson("/api/v1/users/{$this->member->id}/applications")->assertOk()->json('data.*.id');
    }
}
