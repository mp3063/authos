<?php

namespace Tests\Integration\Applications;

use App\Filament\Resources\ApplicationResource\Pages\CreateApplication;
use App\Models\Application;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Once;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Client;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ApplicationSecretExposureTest extends IntegrationTestCase
{
    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();

        $this->owner = $this->createUser([], 'Organization Owner', 'api');
    }

    #[Test]
    public function it_returns_the_secret_on_create(): void
    {
        $response = $this->createThroughTheApi();

        $response->assertCreated();
        $secret = $response->json('data.client_secret');
        $this->assertSame(64, strlen($secret));
        $this->requestClientCredentialsToken($response->json('data.client_id'), $secret)->assertOk();
    }

    #[Test]
    public function it_never_returns_the_secret_on_show_or_index(): void
    {
        $application = Application::factory()->withGrantTypes(['client_credentials'])->create([
            'organization_id' => $this->owner->organization_id,
        ]);

        $show = $this->actingAsApiUserWithToken($this->owner)->getJson("/api/v1/applications/{$application->id}");
        $index = $this->actingAsApiUserWithToken($this->owner)->getJson('/api/v1/applications');

        $show->assertOk()->assertJsonMissingPath('data.client_secret');
        $index->assertOk()->assertJsonMissingPath('data.0.client_secret');
        $this->assertStringNotContainsString($application->plainSecret, $show->getContent());
        $this->assertStringNotContainsString($application->plainSecret, $index->getContent());
    }

    #[Test]
    public function it_returns_a_new_working_secret_on_regenerate(): void
    {
        $application = Application::factory()->withGrantTypes(['client_credentials'])->create([
            'organization_id' => $this->owner->organization_id,
        ]);
        $oldSecret = $application->plainSecret;

        $response = $this->actingAsApiUserWithToken($this->owner)
            ->postJson("/api/v1/applications/{$application->id}/credentials/regenerate");

        $response->assertOk();
        $newSecret = $response->json('data.client_secret');
        $this->assertNotSame($oldSecret, $newSecret);
        $this->requestClientCredentialsToken($application->client_id, $oldSecret)->assertUnauthorized();
        $this->requestClientCredentialsToken($application->client_id, $newSecret)->assertOk();
    }

    #[Test]
    public function it_does_not_store_the_plain_secret(): void
    {
        $created = $this->createThroughTheApi()->assertCreated();
        $application = Application::where('client_id', $created->json('data.client_id'))->firstOrFail();

        $this->actingAsApiUserWithToken($this->owner)
            ->postJson("/api/v1/applications/{$application->id}/credentials/regenerate")
            ->assertOk();
        Application::factory()->create(['client_secret' => 'fixture-secret']);

        $this->assertSame(2, DB::table('applications')->count());
        $this->assertSame([null, null], DB::table('applications')->pluck('client_secret')->all());
    }

    #[Test]
    public function it_clears_plain_secrets_left_by_earlier_versions(): void
    {
        $application = Application::factory()->create();
        DB::table('applications')->where('id', $application->id)->update(['client_secret' => 'legacy-plain-secret']);
        $migration = require database_path('migrations/2026_11_09_233258_null_application_client_secrets.php');

        $migration->up();

        $this->assertNull(DB::table('applications')->where('id', $application->id)->value('client_secret'));
    }

    #[Test]
    public function it_shows_the_secret_once_in_the_panel_after_create(): void
    {
        $this->actingAs($this->createUser(['organization_id' => $this->owner->organization_id], 'Organization Owner', 'web'), 'web');

        Livewire::test(CreateApplication::class)
            ->fillForm(['name' => 'Panel App', 'redirect_uris' => ['https://panel.example.com/cb']])
            ->call('create')
            ->assertHasNoFormErrors();

        $notification = collect($this->sentFilamentNotifications())
            ->first(fn (array $notification): bool => str_contains((string) $notification['body'], 'Copy this secret now. It will not be shown again.'));
        $this->assertNotNull($notification);
        $this->assertSame('persistent', $notification['duration']);
        preg_match('/<code>([A-Za-z0-9]{64})<\/code>/', $notification['body'], $matches);
        $application = Application::where('name', 'Panel App')->firstOrFail();
        $this->assertTrue(password_verify($matches[1], Client::findOrFail($application->client_id)->secret));
        $this->assertNull(DB::table('applications')->where('id', $application->id)->value('client_secret'));
    }

    #[Test]
    public function it_shows_no_secret_after_creating_a_public_app_in_the_panel(): void
    {
        $this->actingAs($this->createUser(['organization_id' => $this->owner->organization_id], 'Organization Owner', 'web'), 'web');

        Livewire::test(CreateApplication::class)
            ->fillForm([
                'name' => 'Public Panel App',
                'client_type' => 'public',
                'redirect_uris' => ['https://public.example.com/cb'],
                'allowed_grant_types' => ['authorization_code'],
            ])
            ->call('create')
            ->assertHasNoFormErrors();

        $this->assertTrue(Application::where('name', 'Public Panel App')->firstOrFail()->isPublicClient());
        $this->assertFalse(collect($this->sentFilamentNotifications())
            ->contains(fn (array $notification): bool => str_contains((string) $notification['body'], 'Copy this secret now.')));
    }

    private function createThroughTheApi(): TestResponse
    {
        return $this->actingAsApiUserWithToken($this->owner)->postJson('/api/v1/applications', [
            'name' => 'API App',
            'redirect_uris' => ['https://api-app.example.com/cb'],
            'allowed_grant_types' => ['client_credentials'],
        ]);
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
