<?php

namespace Tests\Integration\Migration;

use App\Models\Organization;
use App\Services\Auth0\DTOs\Auth0OrganizationDTO;
use App\Services\Auth0\Migration\Importers\OrganizationImporter;
use Illuminate\Support\Arr;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class OrganizationImporterTest extends IntegrationTestCase
{
    #[Test]
    public function it_keeps_the_auth0_data_and_the_brand_colour(): void
    {
        $organization = $this->import(['colors' => ['primary' => '#112233'], 'logo_url' => 'https://cdn.example.com/logo.png']);

        $this->assertSame('org_1', $organization->settings['auth0']['organization_id']);
        $this->assertSame('Acme Inc', $organization->settings['auth0']['display_name']);
        $this->assertSame(['tier' => 'gold'], $organization->settings['auth0']['metadata']);
        $this->assertSame('#112233', $organization->branding->primary_color);
    }

    #[Test]
    public function it_gives_an_imported_organization_the_default_settings(): void
    {
        $organization = $this->import([]);

        $this->assertSame(3600, $organization->sessionTimeout());
        $this->assertEquals(Organization::DEFAULT_SETTINGS, Arr::except($organization->settings, 'auth0'));
    }

    #[Test]
    public function it_imports_an_organization_whose_branding_has_no_colour(): void
    {
        $organization = $this->import(['logo_url' => 'https://cdn.example.com/logo.png']);

        $this->assertNull($organization->branding);
        $this->assertSame('https://cdn.example.com/logo.png', $organization->settings['auth0']['branding']['logo_url']);
    }

    /**
     * @param  array<string, mixed>  $branding
     */
    private function import(array $branding): Organization
    {
        $result = (new OrganizationImporter)->import([Auth0OrganizationDTO::fromArray([
            'id' => 'org_1',
            'name' => 'acme',
            'display_name' => 'Acme Inc',
            'metadata' => ['tier' => 'gold'],
            'branding' => $branding,
        ])]);

        $this->assertSame(1, $result->successful);

        return Organization::where('name', 'acme')->sole();
    }
}
