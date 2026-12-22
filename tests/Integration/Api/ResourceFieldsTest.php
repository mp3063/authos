<?php

namespace Tests\Integration\Api;

use App\Models\Application;
use App\Models\Invitation;
use App\Models\User;
use Illuminate\Support\Facades\Storage;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ResourceFieldsTest extends IntegrationTestCase
{
    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();

        $organization = $this->createOrganization(['logo' => 'https://cdn.example.com/logo.png']);
        $this->owner = $this->createApiOrganizationOwner(['organization_id' => $organization->id]);
        $this->actingAsApiUserWithToken($this->owner);
    }

    #[Test]
    public function an_organization_shows_its_logo(): void
    {
        $this->getJson("/api/v1/organizations/{$this->owner->organization_id}")
            ->assertOk()
            ->assertJsonPath('logo', 'https://cdn.example.com/logo.png');
    }

    #[Test]
    public function an_organization_application_shows_its_scopes_and_description(): void
    {
        Application::factory()->create([
            'organization_id' => $this->owner->organization_id,
            'scopes' => ['openid', 'email'],
            'settings' => ['description' => 'Shop'],
        ]);

        $this->getJson("/api/v1/organizations/{$this->owner->organization_id}/applications")
            ->assertOk()
            ->assertJsonPath('data.0.scopes', ['openid', 'email'])
            ->assertJsonPath('data.0.description', 'Shop');
    }

    #[Test]
    #[DataProvider('avatars')]
    public function a_user_shows_the_address_of_their_avatar(?string $avatar, ?string $expected): void
    {
        Storage::fake('public', ['url' => 'https://files.example.com']);
        $this->owner->update(['avatar' => $avatar]);

        $this->getJson("/api/v1/organizations/{$this->owner->organization_id}/users")
            ->assertOk()
            ->assertJsonPath('data.0.avatar_url', $expected);
    }

    /**
     * @return array<string, array{?string, ?string}>
     */
    public static function avatars(): array
    {
        return [
            'uploaded' => ['avatars/me.png', 'https://files.example.com/avatars/me.png'],
            'from a social login' => ['https://lh3.example.com/me.png', 'https://lh3.example.com/me.png'],
            'none' => [null, null],
        ];
    }

    #[Test]
    public function an_invitation_names_who_invited(): void
    {
        Invitation::factory()->create(['organization_id' => $this->owner->organization_id, 'inviter_id' => $this->owner->id]);

        $this->getJson("/api/v1/organizations/{$this->owner->organization_id}/invitations")
            ->assertOk()
            ->assertJsonPath('data.0.invited_by', $this->owner->id);
    }

    #[Test]
    public function the_active_state_of_a_user_is_a_boolean(): void
    {
        $this->actingAsApiUserWithToken($this->owner->fresh())
            ->getJson('/api/v1/auth/user')
            ->assertOk()
            ->assertJsonPath('is_active', true);
    }

    #[Test]
    public function the_organization_list_counts_users_and_applications(): void
    {
        Application::factory()->count(2)->create(['organization_id' => $this->owner->organization_id]);

        $this->getJson('/api/v1/organizations')
            ->assertOk()
            ->assertJsonPath('data.0.users_count', 1)
            ->assertJsonPath('data.0.applications_count', 2);
    }

    #[Test]
    #[DataProvider('activeFilters')]
    public function the_organization_list_filters_by_active_state(string $value, bool $expected): void
    {
        $this->createOrganization(['is_active' => false]);
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        $states = $this->getJson("/api/v1/organizations?filter[is_active]={$value}")->assertOk()->json('data.*.is_active');

        $this->assertSame([$expected], array_values(array_unique($states)));
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function activeFilters(): array
    {
        return ['true' => ['true', true], '1' => ['1', true], 'false' => ['false', false], '0' => ['0', false]];
    }
}
