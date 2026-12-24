<?php

namespace Tests\Integration\SSO;

use App\Filament\Resources\SSOConfigurationResource\Pages\EditSSOConfiguration;
use App\Filament\Resources\SSOConfigurationResource\Pages\ListSSOConfigurations;
use App\Filament\Resources\SSOConfigurationResource\Pages\ViewSSOConfiguration;
use App\Models\Application;
use App\Models\SSOConfiguration;
use App\Models\User;
use App\Services\SSO\SsoAccessPolicy;
use Illuminate\Support\Facades\Exceptions;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class SsoAllowedDomainsTest extends IntegrationTestCase
{
    private const HINT = 'Enter a host name such as example.com. Its subdomains are included; wildcards, ports and paths are not possible.';

    private User $owner;

    private Application $application;

    protected function setUp(): void
    {
        parent::setUp();

        $this->owner = $this->createApiOrganizationOwner();
        $this->application = $this->createOAuthApplication(['organization_id' => $this->owner->organization_id]);
    }

    #[Test]
    #[TestWith(['*.example.com'])]
    #[TestWith(['https://example.com'])]
    #[TestWith(['example.com:8443'])]
    #[TestWith(['.example.com'])]
    #[TestWith([['example.com']])]
    public function the_api_refuses_an_entry_that_can_match_no_host(mixed $domain): void
    {
        $configuration = $this->configuration(['example.com']);
        $this->actingAsApiUserWithToken($this->owner, ['sso']);

        $this->putJson("/api/v1/sso/configurations/{$configuration->id}", ['allowed_domains' => ['example.org', $domain]])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['allowed_domains.1' => self::HINT]);
        $this->assertSame(['example.com'], $configuration->fresh()->allowed_domains);

        $configuration->delete();
        $this->postJson('/api/v1/sso/configurations', [...$this->urls(), 'application_id' => $this->application->id, 'allowed_domains' => [$domain]])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['allowed_domains.0' => self::HINT]);
        $this->assertDatabaseCount('sso_configurations', 0);
    }

    #[Test]
    #[TestWith(['Example.com', 'https://app.example.com/callback'])]
    #[TestWith(['localhost', 'http://localhost:3000/callback'])]
    #[TestWith(['10.0.0.5', 'https://10.0.0.5/callback'])]
    #[TestWith(['xn--mnchen-3ya.de', 'https://xn--mnchen-3ya.de/callback'])]
    public function a_host_the_api_takes_lets_a_redirect_through(string $domain, string $redirectUri): void
    {
        $configuration = $this->configuration(['other.org']);

        $this->actingAsApiUserWithToken($this->owner, ['sso'])
            ->putJson("/api/v1/sso/configurations/{$configuration->id}", ['allowed_domains' => [$domain]])
            ->assertOk();

        $this->assertTrue(app(SsoAccessPolicy::class)->isValidRedirectUri($redirectUri, $configuration->fresh()));
        $this->assertFalse(app(SsoAccessPolicy::class)->isValidRedirectUri('https://elsewhere.net/callback', $configuration->fresh()));
    }

    #[Test]
    public function the_panel_refuses_a_stored_wildcard_with_a_hint(): void
    {
        $configuration = $this->configuration(['*.example.com']);
        $this->actingAs($this->createSuperAdmin(), 'web');

        Livewire::test(EditSSOConfiguration::class, ['record' => $configuration->getRouteKey()])
            ->call('save')
            ->assertHasErrors('data.allowed_domains.0')
            ->assertSee(self::HINT)
            ->fillForm(['allowed_domains' => ['example.com']])
            ->call('save')
            ->assertHasNoFormErrors();

        $this->assertSame(['example.com'], $configuration->fresh()->allowed_domains);
    }

    #[Test]
    public function the_panel_says_that_an_empty_list_means_the_registered_redirect_uris(): void
    {
        $configuration = $this->configuration([]);
        $this->actingAs($this->createSuperAdmin(), 'web');

        foreach ([[ListSSOConfigurations::class, []], [ViewSSOConfiguration::class, ['record' => $configuration->getRouteKey()]]] as [$page, $parameters]) {
            Livewire::test($page, $parameters)
                ->assertSee('Only the registered redirect URIs')
                ->assertDontSee('All domains allowed');
        }
        Livewire::test(EditSSOConfiguration::class, ['record' => $configuration->getRouteKey()])
            ->assertSee('Hosts a redirect may go to')
            ->assertDontSee('email domains');
    }

    #[Test]
    #[TestWith(['creating', 'post', 400])]
    #[TestWith(['updating', 'put', 404])]
    #[TestWith(['deleting', 'delete', 404])]
    #[TestWith(['retrieved', 'get', 404])]
    public function a_failure_is_reported_and_answered_as_before(string $event, string $method, int $status): void
    {
        $id = $event === 'creating' ? null : $this->configuration(['example.com'])->id;
        $this->actingAsApiUserWithToken($this->owner, ['sso']);
        Exceptions::fake();
        SSOConfiguration::registerModelEvent($event, fn () => throw new RuntimeException('broken'));

        $url = '/api/v1/sso/configurations'.match ($event) {
            'creating' => '',
            'retrieved' => "/{$this->owner->organization_id}",
            default => "/{$id}",
        };
        $this->json($method, $url, $event === 'creating' ? [...$this->urls(), 'application_id' => $this->application->id] : $this->urls())
            ->assertStatus($status);

        Exceptions::assertReported(fn (RuntimeException $exception): bool => $exception->getMessage() === 'broken');
    }

    /**
     * @return array<string, string>
     */
    private function urls(): array
    {
        return ['logout_url' => 'https://app.example.com/out', 'callback_url' => 'https://app.example.com/new'];
    }

    /**
     * @param  list<string>  $domains
     */
    private function configuration(array $domains): SSOConfiguration
    {
        return SSOConfiguration::factory()->create([
            'application_id' => $this->application->id,
            'name' => 'Partner',
            'provider' => 'oidc',
            'is_active' => true,
            'allowed_domains' => $domains,
        ]);
    }

    #[Test]
    public function the_list_shows_the_number_of_domains_once(): void
    {
        $this->actingAs($this->createSuperAdmin());
        SSOConfiguration::factory()->create(['allowed_domains' => ['one.example.com', 'two.example.com', 'three.example.com']]);

        $html = Livewire::test(ListSSOConfigurations::class)->assertOk()->html();

        $this->assertSame(1, substr_count($html, '3 domain(s)'));
    }

    #[Test]
    public function the_list_explains_a_configuration_without_domains(): void
    {
        $this->actingAs($this->createSuperAdmin());
        SSOConfiguration::factory()->create(['allowed_domains' => []]);

        Livewire::test(ListSSOConfigurations::class)->assertSee('Only the registered redirect URIs')->assertDontSee('0 domain(s)');
    }
}
