<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\ApplicationResource\Pages\EditApplication;
use App\Filament\Resources\OrganizationResource\Pages\CreateOrganization;
use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Models\Application;
use App\Models\Organization;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class NestedKeyValueSettingsTest extends IntegrationTestCase
{
    #[Test]
    public function it_creates_an_organization_with_the_default_nested_settings(): void
    {
        $this->actingAs($this->createSuperAdmin(), 'web');

        Livewire::test(CreateOrganization::class)
            ->fillForm(['name' => 'Nested Org', 'slug' => 'nested-org'])
            ->call('create')
            ->assertHasNoFormErrors();

        $settings = Organization::where('slug', 'nested-org')->firstOrFail()->settings;
        $this->assertSame(8, $settings['password_policy']['min_length']);
        $this->assertTrue($settings['password_policy']['require_uppercase']);
    }

    #[Test]
    public function it_keeps_nested_settings_as_arrays_when_an_organization_is_edited(): void
    {
        $this->actingAs($this->createSuperAdmin(), 'web');
        $organization = Organization::factory()->create([
            'settings' => ['require_mfa' => false, 'password_policy' => ['min_length' => 9], 'allowed_domains' => []],
        ]);

        $component = Livewire::test(EditOrganization::class, ['record' => $organization->getRouteKey()]);
        $shownValues = array_column($component->get('data.settings'), 'value', 'key');
        $this->assertSame('{"min_length":9}', $shownValues['password_policy']);

        $component->fillForm(['name' => 'Renamed Org'])
            ->call('save')
            ->assertHasNoFormErrors();

        $settings = $organization->fresh()->settings;
        $this->assertSame(['min_length' => 9], $settings['password_policy']);
        $this->assertSame([], $settings['allowed_domains']);
    }

    #[Test]
    public function it_stores_an_edited_json_value_as_an_array(): void
    {
        $this->actingAs($this->createSuperAdmin(), 'web');
        $organization = Organization::factory()->create(['settings' => ['password_policy' => ['min_length' => 9]]]);

        Livewire::test(EditOrganization::class, ['record' => $organization->getRouteKey()])
            ->fillForm(['settings' => ['password_policy' => '{"min_length": 12}', 'note' => 'plain text']])
            ->call('save')
            ->assertHasNoFormErrors();

        $settings = $organization->fresh()->settings;
        $this->assertSame(['min_length' => 12], $settings['password_policy']);
        $this->assertSame('plain text', $settings['note']);
    }

    #[Test]
    public function it_keeps_list_settings_when_the_panel_edits_an_application(): void
    {
        $owner = $this->createUser([], 'Organization Owner', 'web');
        $this->actingAs($owner, 'web');
        $application = Application::factory()->create([
            'organization_id' => $owner->organization_id,
            'webhook_url' => null,
            'settings' => ['allowed_scopes' => ['openid', 'email'], 'token_lifetime' => 3600],
        ]);

        Livewire::test(EditApplication::class, ['record' => $application->getRouteKey()])
            ->fillForm(['name' => 'Renamed App'])
            ->call('save')
            ->assertHasNoFormErrors();

        $settings = $application->fresh()->settings;
        $this->assertSame(['openid', 'email'], $settings['allowed_scopes']);
        $this->assertSame('confidential', $settings['client_type']);
    }
}
