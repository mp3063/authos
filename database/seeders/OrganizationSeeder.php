<?php

namespace Database\Seeders;

use App\Models\Organization;
use Illuminate\Database\Seeder;

class OrganizationSeeder extends Seeder
{
    public function run(): void
    {
        $organizations = [
            [
                'name' => 'Default Organization',
                'slug' => 'default',
                'settings' => [
                    'branding' => [
                        'logo' => null,
                        'primary_color' => '#3B82F6',
                        'secondary_color' => '#1E293B',
                    ],
                    ...Organization::DEFAULT_SETTINGS,
                ],
                'is_active' => true,
            ],
            [
                'name' => 'Demo Corp',
                'slug' => 'demo-corp',
                'settings' => [
                    'branding' => [
                        'logo' => null,
                        'primary_color' => '#10B981',
                        'secondary_color' => '#374151',
                    ],
                    ...Organization::DEFAULT_SETTINGS,
                    'require_mfa' => true,
                    'session_timeout' => 1800,
                    'password_policy' => [...Organization::DEFAULT_SETTINGS['password_policy'], 'min_length' => 12],
                ],
                'is_active' => true,
            ],
        ];

        foreach ($organizations as $org) {
            Organization::firstOrCreate(
                ['slug' => $org['slug']],
                $org
            );
        }
    }
}
