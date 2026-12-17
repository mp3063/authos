<?php

namespace Tests\Integration\Auth;

use App\Models\User;
use Illuminate\Support\Facades\Hash;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class RetiredRefreshEndpointTest extends IntegrationTestCase
{
    #[Test]
    public function it_points_callers_to_the_oauth_token_endpoint(): void
    {
        $this->postJson('/api/v1/auth/refresh', ['refresh_token' => 'test_refresh_token_1_1700000000'])
            ->assertStatus(410)
            ->assertExactJson([
                'error' => 'endpoint_retired',
                'error_description' => 'Refresh tokens are issued and refreshed only by POST /oauth/token with grant_type=refresh_token.',
            ]);
    }

    #[Test]
    public function it_returns_no_refresh_token_from_login(): void
    {
        User::factory()->create([
            'email' => 'retired-refresh@example.com',
            'password' => Hash::make('password123'),
            'email_verified_at' => now(),
            'is_active' => true,
        ]);

        $this->postJson('/api/v1/auth/login', ['email' => 'retired-refresh@example.com', 'password' => 'password123'])
            ->assertOk()
            ->assertJsonPath('refresh_token', null)
            ->assertJsonStructure(['refresh_token']);
    }
}
