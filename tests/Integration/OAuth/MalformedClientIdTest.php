<?php

namespace Tests\Integration\OAuth;

use App\Models\User;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class MalformedClientIdTest extends IntegrationTestCase
{
    /**
     * @return array<int, string>
     */
    private function clientQueriesDuring(callable $call): array
    {
        $queries = [];
        DB::listen(function ($query) use (&$queries) {
            if (str_contains($query->sql, 'oauth_clients')) {
                $queries[] = $query->sql;
            }
        });

        $call();

        return $queries;
    }

    #[Test]
    public function it_rejects_a_non_uuid_client_id_at_the_token_endpoint_without_querying(): void
    {
        $response = null;

        $queries = $this->clientQueriesDuring(function () use (&$response) {
            $response = $this->postJson('/oauth/token', [
                'grant_type' => 'client_credentials',
                'client_id' => 'not-a-uuid',
                'client_secret' => 'secret',
            ]);
        });

        $response->assertStatus(401)->assertJsonPath('error', 'invalid_client');
        $this->assertSame([], $queries);
    }

    #[Test]
    public function it_rejects_a_non_uuid_client_id_at_the_authorize_endpoint(): void
    {
        $user = User::factory()->create(['email_verified_at' => now()]);
        $this->actingAs($user, 'web');
        $response = null;

        $queries = $this->clientQueriesDuring(function () use (&$response) {
            $response = $this->getJson('/oauth/authorize?'.http_build_query([
                'response_type' => 'code',
                'client_id' => 'not-a-uuid',
                'redirect_uri' => 'https://app.example.com/callback',
                'scope' => 'openid',
            ]));
        });

        $response->assertStatus(401)->assertJsonPath('error', 'invalid_client');
        $this->assertSame([], $queries);
    }
}
