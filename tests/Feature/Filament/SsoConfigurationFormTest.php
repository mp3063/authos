<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\SSOConfigurationResource\Pages\CreateSSOConfiguration;
use App\Filament\Resources\SSOConfigurationResource\Pages\EditSSOConfiguration;
use App\Models\Application;
use App\Models\Organization;
use App\Models\SSOConfiguration;
use Livewire\Features\SupportTesting\Testable;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class SsoConfigurationFormTest extends IntegrationTestCase
{
    #[Test]
    public function it_keeps_settings_and_configuration_keys_the_saml_form_does_not_show(): void
    {
        $configuration = $this->configuration('saml2', [
            'idp_entity_id' => 'https://idp.example.com',
            'idp_sso_url' => 'https://idp.example.com/sso',
            'x509_cert' => 'certificate',
            'sls_url' => 'https://idp.example.com/sls',
        ], ['saml_sso_url' => 'https://idp.example.com/legacy-sso', 'allow_idp_initiated' => false]);

        $this->edit($configuration)
            ->assertSchemaStateSet(['configuration.idp_sso_url' => 'https://idp.example.com/sso', 'configuration.x509_cert' => 'certificate'])
            ->set('data.configuration.idp_entity_id', 'https://new-idp.example.com')
            ->set('data.settings.allow_idp_initiated', true)
            ->call('save')
            ->assertHasNoFormErrors();

        $saved = $configuration->fresh();
        $this->assertSame('https://idp.example.com/legacy-sso', $saved->settings['saml_sso_url']);
        $this->assertTrue($saved->settings['allow_idp_initiated']);
        $this->assertSame('https://idp.example.com/sls', $saved->configuration['sls_url']);
        $this->assertSame('https://new-idp.example.com', $saved->configuration['idp_entity_id']);
    }

    #[Test]
    public function it_edits_and_deletes_keys_of_an_oidc_configuration(): void
    {
        $configuration = $this->configuration('oidc', ['client_id' => 'client', 'obsolete' => 'value']);

        $this->edit($configuration)
            ->fillForm(['oidc_configuration' => ['client_id' => 'renamed-client']])
            ->call('save')
            ->assertHasNoFormErrors();

        $this->assertSame(['client_id' => 'renamed-client'], $configuration->fresh()->configuration);
    }

    #[Test]
    public function it_creates_an_oidc_configuration(): void
    {
        $this->actingAs($this->createSuperAdmin(), 'web');
        $application = Application::factory()->create(['organization_id' => Organization::factory()->create()->id]);

        Livewire::test(CreateSSOConfiguration::class)
            ->fillForm(['provider' => 'oidc'])
            ->call('create')
            ->assertHasFormErrors(['callback_url' => 'required', 'logout_url' => 'required'])
            ->fillForm(['name' => 'Upstream', 'provider' => 'oidc', 'application_id' => $application->id, 'callback_url' => 'https://app.example.com/callback', 'logout_url' => 'https://app.example.com/logout'])
            ->fillForm(['oidc_configuration' => ['client_id' => 'client', 'token_endpoint' => 'https://idp.example.com/token']])
            ->call('create')
            ->assertHasNoFormErrors();

        $created = SSOConfiguration::where('name', 'Upstream')->sole();
        $this->assertSame(['client_id' => 'client', 'token_endpoint' => 'https://idp.example.com/token'], $created->configuration);
        $this->assertSame(3600, $created->getSessionLifetimeInSeconds());
    }

    /**
     * @param  array<string, mixed>  $configuration
     * @param  array<string, mixed>  $settings
     */
    private function configuration(string $provider, array $configuration, array $settings = []): SSOConfiguration
    {
        return SSOConfiguration::factory()->create([
            'application_id' => Application::factory()->create(['organization_id' => Organization::factory()->create()->id])->id,
            'name' => 'Existing',
            'provider' => $provider,
            'session_lifetime' => 60,
            'configuration' => $configuration,
            'settings' => $settings,
        ]);
    }

    private function edit(SSOConfiguration $configuration): Testable
    {
        $this->actingAs($this->createSuperAdmin(), 'web');

        return Livewire::test(EditSSOConfiguration::class, ['record' => $configuration->getRouteKey()]);
    }

    #[Test]
    public function it_rejects_an_empty_session_lifetime_and_an_application_that_already_has_a_configuration(): void
    {
        $existing = $this->configuration('oidc', ['client_id' => 'client']);

        $this->edit($existing)->fillForm(['session_lifetime' => null])->call('save')->assertHasFormErrors(['session_lifetime' => 'required']);
        $this->edit($existing)->call('save')->assertHasNoFormErrors();
        Livewire::test(CreateSSOConfiguration::class)
            ->fillForm(['name' => 'Second', 'provider' => 'oidc', 'application_id' => $existing->application_id, 'callback_url' => 'https://app.example.com/callback', 'logout_url' => 'https://app.example.com/logout'])
            ->call('create')
            ->assertHasFormErrors(['application_id' => 'unique']);
    }
}
