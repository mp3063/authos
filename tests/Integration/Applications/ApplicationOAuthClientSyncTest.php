<?php

namespace Tests\Integration\Applications;

use App\Filament\Resources\ApplicationResource\Pages\CreateApplication;
use App\Filament\Resources\ApplicationResource\Pages\EditApplication;
use App\Filament\Resources\ApplicationResource\Pages\ListApplications;
use App\Filament\Resources\ApplicationResource\Pages\ViewApplication;
use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Filament\Resources\OrganizationResource\RelationManagers\ApplicationsRelationManager;
use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\User;
use App\Services\OAuth\ApplicationOrigins;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Once;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Client;
use Laravel\Passport\Token;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class ApplicationOAuthClientSyncTest extends IntegrationTestCase
{
    private User $admin;

    protected function setUp(): void
    {
        parent::setUp();

        $this->admin = $this->createUser([], 'Organization Owner');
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
        $this->actingAs($this->admin, 'web');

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
        $this->actingAs($this->admin, 'web');

        Livewire::test(CreateApplication::class)
            ->fillForm(['name' => 'Panel SPA', 'client_type' => 'public', 'redirect_uris' => ['https://spa.example.com/cb']])
            ->call('create')
            ->assertHasNoFormErrors();

        $application = Application::where('name', 'Panel SPA')->firstOrFail();
        $this->assertTrue($application->isPublicClient());
        $this->assertFalse(Client::find($application->client_id)->confidential());
    }

    #[Test]
    public function it_does_not_allow_changing_the_client_type(): void
    {
        $credentials = $this->createApplicationThroughTheApi();
        $application = Application::where('client_id', $credentials['client_id'])->firstOrFail();

        $this->actingAsApiUserWithToken($this->apiAdmin())
            ->putJson("/api/v1/applications/{$application->id}", ['settings' => ['client_type' => 'public']])
            ->assertUnprocessable()
            ->assertJsonValidationErrors('settings.client_type');

        $public = Application::factory()->create([
            'organization_id' => $this->admin->organization_id,
            'webhook_url' => null,
            'allowed_grant_types' => ['authorization_code'],
            'settings' => ['client_type' => 'public'],
        ]);
        $this->actingAs($this->admin, 'web');

        Livewire::test(EditApplication::class, ['record' => $public->getRouteKey()])
            ->assertFormFieldIsDisabled('client_type')
            ->fillForm(['name' => 'Still Public'])
            ->call('save')
            ->assertHasNoFormErrors();

        $this->assertTrue($public->fresh()->isPublicClient());
        $this->assertFalse(Client::find($public->client_id)->confidential());
        $this->assertFalse($application->fresh()->isPublicClient());
    }

    #[Test]
    public function it_rejects_password_grant_for_a_public_client(): void
    {
        $this->actingAsApiUserWithToken($this->apiAdmin())
            ->postJson('/api/v1/applications', [
                'name' => 'Public With Password',
                'redirect_uris' => ['https://spa.example.com/cb'],
                'allowed_grant_types' => ['authorization_code', 'password'],
                'settings' => ['client_type' => 'public'],
            ])
            ->assertUnprocessable()
            ->assertJsonValidationErrors('allowed_grant_types');

        $credentials = $this->createApplicationThroughTheApi(['settings' => ['client_type' => 'public']]);
        $application = Application::where('client_id', $credentials['client_id'])->firstOrFail();

        $this->actingAsApiUserWithToken($this->apiAdmin())
            ->putJson("/api/v1/applications/{$application->id}", ['allowed_grant_types' => ['client_credentials']])
            ->assertUnprocessable()
            ->assertJsonValidationErrors('allowed_grant_types');

        $this->actingAs($this->admin, 'web');

        Livewire::test(CreateApplication::class)
            ->fillForm([
                'name' => 'Panel Public Password',
                'client_type' => 'public',
                'redirect_uris' => ['https://spa.example.com/cb'],
                'allowed_grant_types' => ['authorization_code', 'password'],
            ])
            ->call('create')
            ->assertHasFormErrors(['allowed_grant_types']);

        $this->assertFalse(Application::whereIn('name', ['Public With Password', 'Panel Public Password'])->exists());
    }

    #[Test]
    public function it_does_not_mark_a_public_client_as_a_password_client(): void
    {
        $application = Application::factory()->create([
            'allowed_grant_types' => ['authorization_code', 'password'],
            'settings' => ['client_type' => 'public'],
        ]);

        $this->assertFalse(Client::find($application->client_id)->password_client);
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
        $this->actingAs($this->admin, 'web');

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
        $this->assertTrue(password_verify($this->lastNotifiedSecret(), Client::find($application->client_id)->secret));
    }

    #[Test]
    public function it_keeps_custom_schemes_for_a_public_app_edited_from_the_organization(): void
    {
        $this->actingAs($this->admin, 'web');
        $application = Application::factory()->create([
            'organization_id' => $this->admin->organization_id,
            'webhook_url' => null,
            'settings' => ['client_type' => 'public'],
        ]);

        Livewire::test(ApplicationsRelationManager::class, [
            'ownerRecord' => $this->admin->organization,
            'pageClass' => EditOrganization::class,
        ])
            ->callTableAction('edit', $application, data: [
                'name' => 'Native App',
                'redirect_uris' => ['com.example.app:/cb'],
            ])
            ->assertHasNoTableActionErrors();

        $this->assertSame(['com.example.app:/cb'], $application->fresh()->redirect_uris);
    }

    #[Test]
    public function it_rejects_custom_schemes_when_creating_an_app_from_the_organization(): void
    {
        $this->actingAs($this->admin, 'web');

        Livewire::test(ApplicationsRelationManager::class, [
            'ownerRecord' => $this->admin->organization,
            'pageClass' => EditOrganization::class,
        ])
            ->callTableAction('create', data: [
                'name' => 'Native Relation App',
                'redirect_uris' => ['com.example.app:/cb'],
            ])
            ->assertHasTableActionErrors(['redirect_uris.0']);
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
        $this->actingAs($this->admin, 'web');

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
        $this->actingAs($this->admin, 'web');

        Livewire::test(ListApplications::class)->callTableAction('regenerate_secret', $application);
        $listSecret = $this->lastNotifiedSecret();

        $this->requestClientCredentialsToken($application->client_id, $oldSecret)->assertUnauthorized();
        $this->requestClientCredentialsToken($application->client_id, $listSecret)->assertOk();

        Livewire::test(ViewApplication::class, ['record' => $application->getRouteKey()])
            ->callAction('regenerate_secret');
        $viewSecret = $this->lastNotifiedSecret();

        $this->requestClientCredentialsToken($application->client_id, $listSecret)->assertUnauthorized();
        $this->requestClientCredentialsToken($application->client_id, $viewSecret)->assertOk();
    }

    #[Test]
    public function it_revokes_access_and_refresh_tokens_when_the_panel_regenerates_the_secret(): void
    {
        $application = Application::factory()->withGrantTypes(['client_credentials'])->create([
            'organization_id' => $this->admin->organization_id,
        ]);
        $this->requestClientCredentialsToken($application->client_id, $application->plainSecret)->assertOk();
        $tokenId = Token::where('client_id', $application->client_id)->value('id');
        DB::table('oauth_refresh_tokens')->insert(['id' => Str::random(80), 'access_token_id' => $tokenId, 'revoked' => false, 'expires_at' => now()->addDay()]);
        $this->actingAs($this->admin, 'web');

        Livewire::test(ViewApplication::class, ['record' => $application->getRouteKey()])->callAction('regenerate_secret');

        $this->assertSame(0, Token::where('client_id', $application->client_id)->count());
        $this->assertSame(0, DB::table('oauth_refresh_tokens')->where('access_token_id', $tokenId)->count());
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

    #[Test]
    public function it_revokes_passport_clients_when_the_organization_is_soft_deleted(): void
    {
        $application = Application::factory()->withGrantTypes(['client_credentials'])->create();
        $this->requestClientCredentialsToken($application->client_id, $application->plainSecret)->assertOk();

        $application->organization->delete();

        $this->requestClientCredentialsToken($application->client_id, $application->plainSecret)
            ->assertUnauthorized()
            ->assertJsonPath('error', 'invalid_client');
        $this->assertTrue(Client::find($application->client_id)->revoked);
    }

    #[Test]
    public function it_deletes_passport_clients_when_the_organization_is_force_deleted(): void
    {
        $application = Application::factory()->withGrantTypes(['client_credentials'])->create();
        $this->requestClientCredentialsToken($application->client_id, $application->plainSecret)->assertOk();

        $application->organization->forceDelete();

        $this->assertNull(Client::find($application->client_id));
        $this->assertNull(Application::find($application->id));
        $this->requestClientCredentialsToken($application->client_id, $application->plainSecret)
            ->assertUnauthorized()
            ->assertJsonPath('error', 'invalid_client');
    }

    #[Test]
    public function it_keeps_the_client_when_the_application_delete_fails(): void
    {
        $application = Application::factory()->withGrantTypes(['client_credentials'])->create();
        $log = AuthenticationLog::factory()->create(['application_id' => $application->id]);
        $this->requestClientCredentialsToken($application->client_id, $application->plainSecret)->assertOk();
        Application::deleted(fn () => throw new RuntimeException('stuck'));

        $this->assertThrows(fn () => $application->delete(), RuntimeException::class, 'stuck');

        $this->assertNotNull(Application::find($application->id));
        $this->assertSame($application->id, $log->fresh()->application_id);
        $this->assertNotNull(Client::find($application->client_id));
        $this->assertSame(1, Token::where('client_id', $application->client_id)->count());
        $this->requestClientCredentialsToken($application->client_id, $application->plainSecret)->assertOk();
    }

    #[Test]
    public function it_keeps_the_client_revoked_while_the_organization_is_soft_deleted(): void
    {
        $application = Application::factory()->withGrantTypes(['client_credentials'])->create();
        $organization = $application->organization;
        $organization->delete();

        $application->refresh()->update(['is_active' => true]);

        $this->requestClientCredentialsToken($application->client_id, $application->plainSecret)->assertUnauthorized();

        $organization->restore();
        $application->refresh()->update(['is_active' => true]);

        $this->requestClientCredentialsToken($application->client_id, $application->plainSecret)->assertOk();
    }

    #[Test]
    public function it_brings_the_applications_back_with_their_organization(): void
    {
        $active = Application::factory()->withGrantTypes(['client_credentials'])->create(['allowed_origins' => ['https://active.example.com']]);
        $inactive = Application::factory()->withGrantTypes(['client_credentials'])->create(['organization_id' => $active->organization_id, 'is_active' => false]);
        $this->assertContains('https://active.example.com', app(ApplicationOrigins::class)->all());

        $active->organization->delete();

        $this->requestClientCredentialsToken($active->client_id, $active->plainSecret)->assertUnauthorized();
        $this->assertNotContains('https://active.example.com', app(ApplicationOrigins::class)->all());

        Organization::withTrashed()->findOrFail($active->organization_id)->restore();

        $this->requestClientCredentialsToken($active->client_id, $active->plainSecret)->assertOk();
        $this->assertContains('https://active.example.com', app(ApplicationOrigins::class)->all());
        $this->requestClientCredentialsToken($inactive->client_id, $inactive->plainSecret)->assertUnauthorized();
    }

    private function apiAdmin(): User
    {
        return $this->createUser(['organization_id' => $this->admin->organization_id], 'Organization Owner');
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

    private function lastNotifiedSecret(): string
    {
        $body = collect($this->sentFilamentNotifications())
            ->last(fn (array $notification): bool => str_contains((string) $notification['body'], 'Copy this secret now. It will not be shown again.'))['body'];
        preg_match('/<code>([A-Za-z0-9]{64})<\/code>/', $body, $matches);

        return $matches[1];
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
