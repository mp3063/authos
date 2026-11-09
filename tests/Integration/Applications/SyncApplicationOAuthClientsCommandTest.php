<?php

namespace Tests\Integration\Applications;

use App\Models\Application;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class SyncApplicationOAuthClientsCommandTest extends IntegrationTestCase
{
    private function legacyApplication(array $attributes = [], bool $withClient = true): Application
    {
        $application = Application::withoutEvents(fn () => Application::factory()->create([
            'client_id' => (string) Str::uuid(),
            'passport_client_id' => null,
            'client_secret' => 'legacy-secret',
            ...$attributes,
        ]));

        if ($withClient) {
            $client = Passport::client()->newQuery()->forceCreate([
                'name' => 'stale name',
                'secret' => 'legacy-secret',
                'redirect' => 'https://stale.example.com/cb',
                'personal_access_client' => false,
                'password_client' => false,
                'revoked' => false,
            ]);
            $application->forceFill(['passport_client_id' => $client->id])->saveQuietly();
        }

        return $application->fresh();
    }

    #[Test]
    public function it_reports_changes_without_writing_on_dry_run(): void
    {
        $linked = $this->legacyApplication();
        $unlinked = $this->legacyApplication([], false);
        $originalClientId = $linked->client_id;
        $clientCount = Client::count();

        $this->artisan('oauth:sync-application-clients', ['--dry-run' => true])
            ->expectsOutputToContain('Would update 2 applications')
            ->assertSuccessful();

        $this->assertSame($originalClientId, $linked->fresh()->client_id);
        $this->assertNull($unlinked->fresh()->passport_client_id);
        $this->assertSame($clientCount, Client::count());
        $this->assertSame('stale name', Client::find($linked->passport_client_id)->name);
    }

    #[Test]
    public function it_points_client_id_at_the_existing_passport_client(): void
    {
        $application = $this->legacyApplication(['name' => 'Fresh Name', 'redirect_uris' => ['https://fresh.example.com/cb']]);

        $this->artisan('oauth:sync-application-clients')->assertSuccessful();

        $application->refresh();
        $this->assertSame($application->passport_client_id, $application->client_id);
        $client = Client::find($application->client_id);
        $this->assertSame('Fresh Name', $client->name);
        $this->assertSame(['https://fresh.example.com/cb'], $client->redirect_uris);
    }

    #[Test]
    public function it_creates_a_client_for_an_application_without_one(): void
    {
        $application = $this->legacyApplication([], false);

        $this->artisan('oauth:sync-application-clients')
            ->expectsOutputToContain("Application {$application->id} ({$application->name}) needs its secret re-issued")
            ->assertSuccessful();

        $application->refresh();
        $this->assertNotNull($application->passport_client_id);
        $this->assertSame($application->passport_client_id, $application->client_id);
        $this->assertNotNull(Client::find($application->client_id)->secret);
    }

    #[Test]
    public function it_creates_a_secretless_client_for_a_public_application_without_one(): void
    {
        $application = $this->legacyApplication(['settings' => ['client_type' => 'public']], false);

        $this->artisan('oauth:sync-application-clients')
            ->doesntExpectOutputToContain('needs its secret re-issued')
            ->assertSuccessful();

        $this->assertNull(Client::find($application->fresh()->client_id)->secret);
    }

    #[Test]
    public function it_is_idempotent(): void
    {
        $this->legacyApplication();
        $this->legacyApplication([], false);

        $this->artisan('oauth:sync-application-clients')->expectsOutputToContain('Updated 2 applications')->assertSuccessful();
        $this->artisan('oauth:sync-application-clients')->expectsOutputToContain('Updated 0 applications')->assertSuccessful();
    }
}
