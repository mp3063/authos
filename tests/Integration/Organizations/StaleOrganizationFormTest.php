<?php

namespace Tests\Integration\Organizations;

use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Models\Organization;
use Livewire\Features\SupportTesting\Testable;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class StaleOrganizationFormTest extends IntegrationTestCase
{
    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = $this->createOrganization(['name' => 'First', 'slug' => 'first', 'is_active' => true]);
        $this->actingAs($this->createSuperAdmin(), 'web');
    }

    #[Test]
    public function a_form_opened_before_the_organization_was_switched_off_does_not_switch_it_on_again(): void
    {
        $form = $this->openForm();
        Organization::findOrFail($this->organization->id)->update(['is_active' => false, 'slug' => 'moved']);

        $form->set('data.name', 'Renamed')->call('save')->assertHasNoFormErrors();

        $this->assertStored('Renamed', 'moved', false);
    }

    #[Test]
    public function a_form_without_changes_writes_nothing(): void
    {
        $form = $this->openForm();
        Organization::findOrFail($this->organization->id)->update(['name' => 'Second', 'slug' => 'second', 'is_active' => false]);

        $form->call('save')->assertHasNoFormErrors();

        $this->assertStored('Second', 'second', false);
    }

    #[Test]
    public function it_writes_every_field_that_was_changed_in_the_form(): void
    {
        $this->openForm()
            ->fillForm(['name' => 'Renamed', 'slug' => 'renamed', 'is_active' => false])
            ->call('save')
            ->assertHasNoFormErrors();

        $this->assertStored('Renamed', 'renamed', false);
    }

    private function openForm(): Testable
    {
        return Livewire::test(EditOrganization::class, ['record' => $this->organization->getRouteKey()]);
    }

    private function assertStored(string $name, string $slug, bool $active): void
    {
        $stored = $this->organization->fresh();
        $this->assertSame([$name, $slug, $active], [$stored->name, $stored->slug, $stored->is_active]);
    }
}
