<?php

namespace Tests\Integration\Applications;

use App\Filament\Resources\ApplicationResource\Pages\CreateApplication;
use App\Filament\Resources\ApplicationResource\Pages\EditApplication;
use App\Filament\Resources\ApplicationResource\Pages\ListApplications;
use App\Filament\Resources\ApplicationResource\Pages\ViewApplication;
use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Filament\Resources\OrganizationResource\RelationManagers\ApplicationsRelationManager;
use App\Models\Application;
use App\Models\User;
use Illuminate\Database\QueryException;
use Illuminate\Support\Once;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Client;
use Laravel\Passport\Token;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ApplicationOAuthClientSyncTest extends IntegrationTestCase
{
    private User $admin;

    protected function setUp(): void
    {
        parent::setUp();

        $this->admin = $this->createUser([], 'Organization Owner', 'web');
    }

    #[Test]
    public function it_creates_a_passport_client_whose_id_is_the_application_client_id(): void
    {
        $application = Application::factory()->create();

        $this->assertNotNull(Client::find($application->client_id));
        $this->assertSame($application->client_id, $application->passport_client_id);
        $this->assertSame(1, Client::where('name', $application->name)->count());
    }

    #[Test]
    public function it_creates_the_client_for_applications_created_in_the_panel(): void
    {
        $this->actingAs($this->admin);

        Livewire::test(CreateApplication::class)
            ->fillForm(['name' => 'Panel App', 'redirect_uris' => ['https://panel.example.com/cb']])
            ->call('create')
            ->assertHasNoFormErrors();

        $application = Application::where('name', 'Panel App')->firstOrFail();
        $client = Client::find($application->client_id);
        $this->assertNotNull($client);
        $this->assertSame($application->client_id, $application->passport_client_id);
        $this->assertSame(['https://panel.example.com/cb'], $client->redirect_uris);
    }

    #[Test]
    public function it_creates_a_public_client_from_the_panel(): void
    {
        $this->actingAs($this->admin);

        Livewire::test(CreateApplication::class)
            ->fillForm(['name' => 'Panel SPA', 'client_type' => 'public', 'redirect_uris' => ['https://spa.example.com/cb']])
            ->call('create')
            ->assertHasNoFormErrors();

        $application = Application::where('name', 'Panel SPA')->firstOrFail();
        $this->assertTrue($application->isPublicClient());
        $this->assertFalse(Client::find($application->client_id)->confidential());
    }

    #[Test]
    public function it_drops_the_secret_when_the_panel_switches_an_application_to_public(): void
    {
        $application = Application::factory()->create(['organization_id' => $this->admin->organization_id, 'webhook_url' => null]);
        $this->actingAs($this->admin);

        Livewire::test(EditApplication::class, ['record' => $application->getRouteKey()])
            ->assertFormSet(['client_type' => 'confidential'])
            ->fillForm(['client_type' => 'public'])
            ->call('save')
            ->assertHasNoFormErrors();

        $this->assertTrue($application->fresh()->isPublicClient());
        $this->assertFalse(Client::find($application->client_id)->confidential());
    }

    #[Test]
    public function it_leaves_no_client_behind_when_the_application_insert_fails(): void
    {
        try {
            Application::create(['name' => 'Orphan App', 'redirect_uris' => ['https://orphan.example.com/cb']]);
            $this->fail('The insert without an organization should fail.');
        } catch (QueryException) {
        }

        $this->assertFalse(Client::where('name', 'Orphan App')->exists());
    }

    #[Test]
    public function it_creates_the_client_for_applications_created_from_the_organization_relation_manager(): void
    {
        $this->actingAs($this->admin);

        Livewire::test(ApplicationsRelationManager::class, [
            'ownerRecord' => $this->admin->organization,
            'pageClass' => EditOrganization::class,
        ])
            ->callTableAction('create', data: [
                'name' => 'Relation App',
                'redirect_uris' => ['https://relation.example.com/cb'],
            ])
            ->assertHasNoTableActionErrors();

        $application = Application::where('name', 'Relation App')->firstOrFail();
        $this->assertNotNull(Client::find($application->client_id));
        $this->assertSame($application->client_id, $application->passport_client_id);
    }

    #[Test]
    public function it_issues_a_client_credentials_token_with_the_credentials_the_api_returns(): void
    {
        $credentials = $this->createApplicationThroughTheApi(['allowed_grant_types' => ['client_credentials']]);

        $response = $this->requestClientCredentialsToken($credentials['client_id'], $credentials['client_secret']);

        $response->assertOk();
        $this->assertNotEmpty($response->json('access_token'));
    }

    #[Test]
    public function it_creates_a_public_client_without_a_secret(): void
    {
        $credentials = $this->createApplicationThroughTheApi([
            'allowed_grant_types' => ['authorization_code'],
            'settings' => ['client_type' => 'public', 'require_pkce' => false],
        ]);

        $this->assertEmpty($credentials['client_secret']);
        $client = Client::find($credentials['client_id']);
        $this->assertFalse($client->confidential());
        $application = Application::where('client_id', $credentials['client_id'])->firstOrFail();
        $this->assertTrue($application->settings['require_pkce']);
    }

    #[Test]
    public function it_syncs_redirect_uris_and_name_to_the_passport_client(): void
    {
        $credentials = $this->createApplicationThroughTheApi();
        $application = Application::where('client_id', $credentials['client_id'])->firstOrFail();

        $this->actingAsApiUserWithToken($this->apiAdmin())
            ->putJson("/api/v1/applications/{$application->id}", [
                'name' => 'Renamed App',
                'redirect_uris' => ['https://new.example.com/cb', 'https://new.example.com/cb2'],
            ])
            ->assertOk();

        $client = Client::find($application->client_id);
        $this->assertSame('Renamed App', $client->name);
        $this->assertSame(['https://new.example.com/cb', 'https://new.example.com/cb2'], $client->redirect_uris);
    }

    #[Test]
    public function it_revokes_the_client_when_the_application_is_deactivated(): void
    {
        $application = Application::factory()->withGrantTypes(['client_credentials'])->create([
            'organization_id' => $this->admin->organization_id,
        ]);
        $secret = $application->plainSecret;
        $this->actingAs($this->admin);

        Livewire::test(ListApplications::class)->callTableBulkAction('deactivate', [$application]);

        $this->requestClientCredentialsToken($application->client_id, $secret)
            ->assertUnauthorized()
            ->assertJsonPath('error', 'invalid_client');

        Livewire::test(ListApplications::class)->callTableBulkAction('activate', [$application]);

        $this->requestClientCredentialsToken($application->client_id, $secret)->assertOk();
    }

    #[Test]
    public function it_rotates_the_passport_secret_when_the_panel_regenerates_it(): void
    {
        $application = Application::factory()->withGrantTypes(['client_credentials'])->create([
            'organization_id' => $this->admin->organization_id,
        ]);
        $oldSecret = $application->plainSecret;
        $this->actingAs($this->admin);

        Livewire::test(ListApplications::class)->callTableAction('regenerate_secret', $application);
        $listSecret = $application->fresh()->client_secret;

        $this->requestClientCredentialsToken($application->client_id, $oldSecret)->assertUnauthorized();
        $this->requestClientCredentialsToken($application->client_id, $listSecret)->assertOk();

        Livewire::test(ViewApplication::class, ['record' => $application->getRouteKey()])
            ->callAction('regenerate_secret');
        $viewSecret = $application->fresh()->client_secret;

        $this->requestClientCredentialsToken($application->client_id, $listSecret)->assertUnauthorized();
        $this->requestClientCredentialsToken($application->client_id, $viewSecret)->assertOk();
    }

    #[Test]
    public function it_deletes_the_client_and_tokens_with_the_application(): void
    {
        $credentials = $this->createApplicationThroughTheApi(['allowed_grant_types' => ['client_credentials']]);
        $this->requestClientCredentialsToken($credentials['client_id'], $credentials['client_secret'])->assertOk();
        $application = Application::where('client_id', $credentials['client_id'])->firstOrFail();
        $this->assertSame(1, Token::where('client_id', $application->client_id)->count());

        $this->actingAsApiUserWithToken($this->apiAdmin())
            ->deleteJson("/api/v1/applications/{$application->id}")
            ->assertNoContent();

        $this->assertNull(Client::find($credentials['client_id']));
        $this->assertSame(0, Token::where('client_id', $credentials['client_id'])->count());
    }

    private function apiAdmin(): User
    {
        return $this->createUser(['organization_id' => $this->admin->organization_id], 'Organization Owner', 'api');
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array{client_id: string, client_secret: ?string}
     */
    private function createApplicationThroughTheApi(array $overrides = []): array
    {
        $response = $this->actingAsApiUserWithToken($this->apiAdmin())
            ->postJson('/api/v1/applications', array_merge([
                'name' => 'API App',
                'redirect_uris' => ['https://api-app.example.com/cb'],
                'allowed_grant_types' => ['authorization_code', 'refresh_token'],
            ], $overrides))
            ->assertCreated();

        return [
            'client_id' => $response->json('data.client_id'),
            'client_secret' => $response->json('data.client_secret'),
        ];
    }

    private function requestClientCredentialsToken(string $clientId, ?string $clientSecret): TestResponse
    {
        Once::flush();

        return $this->postJson('/oauth/token', [
            'grant_type' => 'client_credentials',
            'client_id' => $clientId,
            'client_secret' => $clientSecret,
        ]);
    }
}
