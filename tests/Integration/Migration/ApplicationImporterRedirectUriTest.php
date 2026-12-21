<?php

namespace Tests\Integration\Migration;

use App\Models\Application;
use App\Models\Organization;
use App\Services\Auth0\DTOs\Auth0ClientDTO;
use App\Services\Auth0\Migration\Importers\ApplicationImporter;
use App\Services\Auth0\Migration\ImportResult;
use App\Services\Auth0\Migration\MigrationResult;
use App\Services\Auth0\Migration\RollbackService;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ApplicationImporterRedirectUriTest extends IntegrationTestCase
{
    #[Test]
    public function it_imports_logout_urls_as_post_logout_redirect_uris(): void
    {
        $application = $this->import([
            'callbacks' => ['https://app.example.com/callback'],
            'allowed_logout_urls' => ['https://app.example.com/signed-out'],
        ]);

        $this->assertSame(['https://app.example.com/callback'], $application->redirect_uris);
        $this->assertSame(['https://app.example.com/signed-out'], $application->post_logout_redirect_uris);
    }

    #[Test]
    public function it_skips_an_invalid_callback_with_a_note(): void
    {
        $importer = new ApplicationImporter(Organization::factory()->create());

        $result = $importer->import([Auth0ClientDTO::fromArray([
            'client_id' => 'auth0-client',
            'name' => 'Imported App',
            'callbacks' => [
                'https://app.example.com/callback',
                'https://app.example.com/callback#fragment',
                'javascript:alert(1)',
                'https://*.example.com/callback',
            ],
        ])]);

        $application = Application::where('name', 'Imported App')->firstOrFail();
        $this->assertSame(['https://app.example.com/callback'], $application->redirect_uris);
        $this->assertCount(3, array_filter($result->getSkipped(), fn ($reason) => str_contains((string) json_encode($reason), 'redirect URI')));
    }

    #[Test]
    public function it_keeps_a_native_apps_custom_scheme_callback_as_a_public_client(): void
    {
        $application = $this->import([
            'app_type' => 'native',
            'callbacks' => ['com.example.app:/callback'],
        ]);

        $this->assertSame(['com.example.app:/callback'], $application->redirect_uris);
        $this->assertTrue($application->isPublicClient());
    }

    /**
     * @param  array<string, mixed>  $client
     */
    private function import(array $client): Application
    {
        (new ApplicationImporter(Organization::factory()->create()))->import([
            Auth0ClientDTO::fromArray(['client_id' => 'auth0-client', 'name' => 'Imported App', ...$client]),
        ]);

        return Application::where('name', 'Imported App')->firstOrFail();
    }

    #[Test]
    public function it_keeps_auth0_client_details_in_settings(): void
    {
        $application = $this->import([
            'app_type' => 'spa',
            'callbacks' => ['https://app.example.com/callback'],
            'grant_types' => ['authorization_code', 'implicit'],
            'client_metadata' => ['tier' => 'gold'],
        ]);

        $this->assertEquals([
            'client_id' => 'auth0-client',
            'app_type' => 'spa',
            'grant_types' => ['authorization_code', 'implicit'],
            'client_metadata' => ['tier' => 'gold'],
        ], $application->settings['auth0']);
        $this->assertSame('public', $application->settings['client_type']);
    }

    #[Test]
    public function it_imports_web_origins_as_allowed_origins_and_skips_wildcards(): void
    {
        $importer = new ApplicationImporter(Organization::factory()->create());

        $result = $importer->import([Auth0ClientDTO::fromArray([
            'client_id' => 'auth0-client',
            'name' => 'Imported App',
            'allowed_origins' => ['https://spa.example.com'],
            'web_origins' => ['https://spa.example.com', 'https://admin.example.com', 'https://*.example.com'],
        ])]);

        $this->assertSame(['https://spa.example.com', 'https://admin.example.com'], Application::where('name', 'Imported App')->sole()->allowed_origins);
        $this->assertCount(1, array_filter($result->getSkipped(), fn ($reason) => str_contains((string) json_encode($reason), 'origin')));
    }

    #[Test]
    public function it_rolls_back_imported_applications_only(): void
    {
        $organization = Organization::factory()->create();
        $existing = Application::factory()->create(['organization_id' => $organization->id]);
        $imported = (new ApplicationImporter($organization))->import([Auth0ClientDTO::fromArray(['client_id' => 'auth0-client', 'name' => 'Imported App', 'callbacks' => ['https://app.example.com/callback']])]);
        $imported->addSuccess('existing', $existing->id);

        (new RollbackService)->partialRollback(new MigrationResult(users: new ImportResult, applications: $imported, roles: new ImportResult, organizations: new ImportResult), 'applications');

        $this->assertDatabaseMissing('applications', ['name' => 'Imported App']);
        $this->assertModelExists($existing);
    }
}
