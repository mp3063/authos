<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Filament\Resources\OrganizationResource\Pages\ListOrganizations;
use App\Filament\Resources\OrganizationResource\RelationManagers\ApplicationsRelationManager;
use App\Models\Application;
use App\Models\Organization;
use App\Models\User;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Feature\Filament\Concerns\CallsHiddenActions;
use Tests\Integration\IntegrationTestCase;

class OrganizationActionAuthorizationTest extends IntegrationTestCase
{
    use CallsHiddenActions;

    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = $this->createOrganization(['is_active' => true]);
    }

    private function actingAsRole(string $role): User
    {
        $user = $this->createUser(['organization_id' => $this->organization->id], $role);
        $this->actingAs($user);

        return $user;
    }

    #[Test]
    #[TestWith(['activate', false])]
    #[TestWith(['deactivate', true])]
    public function it_forbids_a_status_change_for_a_role_without_the_permission(string $action, bool $isActive): void
    {
        $this->actingAs($this->createUser(['organization_id' => $this->organization->id], 'Organization Admin'));
        $list = Livewire::test(ListOrganizations::class);
        $this->organization->updateQuietly(['is_active' => $isActive]);

        $list->callTableBulkAction($action, [$this->organization]);

        $this->assertSame($isActive, $this->organization->fresh()->is_active);
    }

    #[Test]
    #[TestWith(['activate', true])]
    #[TestWith(['deactivate', false])]
    public function a_status_change_from_a_stale_list_does_what_it_says(string $action, bool $expected): void
    {
        $this->actingAs($this->createSuperAdmin());
        $changed = $this->createOrganization(['is_active' => $expected]);
        $unchanged = $this->createOrganization(['is_active' => ! $expected]);

        Livewire::test(ListOrganizations::class)->callTableBulkAction($action, [$changed, $unchanged])->assertHasNoErrors();

        $this->assertSame($expected, $changed->fresh()->is_active);
        $this->assertSame($expected, $unchanged->fresh()->is_active);
    }

    #[Test]
    public function an_owner_can_deactivate_their_organization(): void
    {
        $this->actingAsRole('Organization Owner');

        Livewire::test(ListOrganizations::class)->callTableBulkAction('deactivate', [$this->organization]);

        $this->assertFalse($this->organization->fresh()->is_active);
    }

    #[Test]
    public function it_forbids_bulk_delete_for_a_role_without_the_permission(): void
    {
        $this->actingAsRole('Organization Owner');

        Livewire::test(ListOrganizations::class)
            ->callTableBulkAction('delete', [$this->organization]);

        $this->assertNotNull(Organization::find($this->organization->id));
    }

    #[Test]
    public function a_super_admin_can_bulk_delete_organizations(): void
    {
        $this->actingAs($this->createSuperAdmin());

        Livewire::test(ListOrganizations::class)
            ->callTableBulkAction('delete', [$this->organization]);

        $this->assertNull(Organization::find($this->organization->id));
    }

    #[Test]
    public function it_forbids_deleting_applications_in_bulk_from_the_organization_page_for_a_role_without_the_permission(): void
    {
        $this->actingAsRole('Organization Member');
        $application = Application::factory()->create(['organization_id' => $this->organization->id]);

        $component = Livewire::test(ApplicationsRelationManager::class, ['ownerRecord' => $this->organization, 'pageClass' => EditOrganization::class])
            ->assertTableBulkActionHidden('delete');
        $this->forceTableBulkAction($component, 'delete', [$application]);

        $this->assertNotNull(Application::find($application->id));
    }
}
