<?php

declare(strict_types=1);

namespace App\Services\Auth0\Migration\Importers;

use App\Models\Organization;
use App\Models\OrganizationBranding;
use App\Services\Auth0\DTOs\Auth0OrganizationDTO;
use App\Services\Auth0\Migration\ImportResult;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

class OrganizationImporter
{
    /**
     * Import organizations from Auth0
     *
     * @param  array<int, Auth0OrganizationDTO>  $auth0Organizations
     */
    public function import(array $auth0Organizations, bool $dryRun = false): ImportResult
    {
        $result = new ImportResult;

        foreach ($auth0Organizations as $auth0Org) {
            try {
                // Check if organization already exists
                if (Organization::where('name', $auth0Org->name)->exists()) {
                    $result->addSkipped("Organization with name {$auth0Org->name} already exists");

                    continue;
                }

                if ($dryRun) {
                    $result->addSuccess($auth0Org, null);

                    continue;
                }

                // Import organization
                $organization = $this->importOrganization($auth0Org);

                $result->addSuccess($auth0Org, $organization->id);
            } catch (\Throwable $e) {
                $result->addFailure($auth0Org, $e);
            }
        }

        return $result;
    }

    /**
     * Import a single organization
     */
    private function importOrganization(Auth0OrganizationDTO $auth0Org): Organization
    {
        return DB::transaction(function () use ($auth0Org) {
            // Create organization
            $organization = Organization::create([
                'name' => $auth0Org->name,
                'slug' => $this->uniqueSlug($auth0Org->name),
                'is_active' => true,
                'settings' => [
                    ...Organization::DEFAULT_SETTINGS,
                    'auth0' => [
                        'organization_id' => $auth0Org->id,
                        'display_name' => $auth0Org->displayName,
                        'metadata' => $auth0Org->metadata,
                        'branding' => $auth0Org->branding,
                    ],
                ],
            ]);

            $this->importBranding($organization, $auth0Org);

            return $organization;
        });
    }

    private function uniqueSlug(string $name): string
    {
        $base = Str::slug($name) ?: 'organization';
        $slug = $base;

        for ($suffix = 2; Organization::withTrashed()->where('slug', $slug)->exists(); $suffix++) {
            $slug = $base.'-'.$suffix;
        }

        return $slug;
    }

    private function importBranding(Organization $organization, Auth0OrganizationDTO $auth0Org): void
    {
        $primaryColor = $auth0Org->getPrimaryColor();

        if ($primaryColor !== null && preg_match('/^#[0-9A-Fa-f]{6}$/', $primaryColor) === 1) {
            OrganizationBranding::updateOrCreate(['organization_id' => $organization->id], ['primary_color' => $primaryColor]);
        }
    }
}
