<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\ApplicationResource\Pages\EditApplication;
use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Filament\Resources\OrganizationResource\RelationManagers\ApplicationsRelationManager;
use App\Models\Application;
use App\Models\Organization;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ApplicationUriListsTest extends IntegrationTestCase
{
    private Application $application;

    private Organization $organization;

    /**
     * @var array<string, list<string>>
     */
    private array $tooMany;

    protected function setUp(): void
    {
        parent::setUp();

        config(['oauth.clients.max_redirect_uris' => 2]);
        $this->organization = Organization::factory()->create();
        $this->application = Application::factory()->create(['organization_id' => $this->organization->id]);
        $this->tooMany = [
            'redirect_uris' => ['https://a.example.com/cb', 'https://b.example.com/cb', 'https://c.example.com/cb'],
            'allowed_origins' => ['https://spa.example.com/app'],
        ];
        $this->actingAs($this->createSuperAdmin(), 'web');
    }

    #[Test]
    public function it_applies_the_limits_on_the_application_form(): void
    {
        Livewire::test(EditApplication::class, ['record' => $this->application->getRouteKey()])
            ->fillForm($this->tooMany)
            ->call('save')
            ->assertHasFormErrors(['redirect_uris', 'allowed_origins.0']);
    }

    #[Test]
    public function it_applies_the_limits_in_the_organization_relation_manager(): void
    {
        Livewire::test(ApplicationsRelationManager::class, ['ownerRecord' => $this->organization, 'pageClass' => EditOrganization::class])
            ->callTableAction('edit', $this->application, data: $this->tooMany)
            ->assertHasTableActionErrors(['redirect_uris', 'allowed_origins.0']);
    }
}
