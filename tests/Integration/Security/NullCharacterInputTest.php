<?php

namespace Tests\Integration\Security;

use App\Models\User;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class NullCharacterInputTest extends IntegrationTestCase
{
    /**
     * @return array<string, array{array<string, mixed>, string}>
     */
    public static function profiles(): array
    {
        return [
            'value' => [['name' => "Ann\0a"], 'name'],
            'end of a value' => [['name' => "Ann\0"], 'name'],
            'nested value' => [['profile' => ['bio' => "a\0b"]], 'profile.bio'],
            'nested key' => [['profile' => ["b\0io" => 'text']], 'profile'],
        ];
    }

    /**
     * @param  array<string, mixed>  $input
     */
    #[Test]
    #[DataProvider('profiles')]
    public function it_refuses_a_profile_with_a_null_character(array $input, string $field): void
    {
        $user = $this->createApiUser(['organization_id' => $this->createOrganization()->id, 'name' => 'Original Name']);

        $this->actingAs($user, 'api')
            ->putJson('/api/v1/profile', $input)
            ->assertUnprocessable()
            ->assertJsonValidationErrors($field);

        $this->assertSame('Original Name', $user->fresh()->name);
    }

    #[Test]
    public function it_refuses_a_null_character_in_the_query_string(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->createOrganization()->id]);

        $this->actingAs($owner, 'api')
            ->getJson('/api/v1/users?search=a%00b')
            ->assertUnprocessable()
            ->assertJsonValidationErrors('search');
    }

    #[Test]
    public function it_refuses_a_null_character_at_the_api_sign_in(): void
    {
        $user = User::factory()->create(['organization_id' => $this->createOrganization()->id]);

        $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => "pass\0word"])
            ->assertUnprocessable()
            ->assertJsonValidationErrors('password');
    }

    #[Test]
    public function it_refuses_a_null_character_at_the_hosted_sign_in(): void
    {
        $this->post('/login', ['email' => "ann\0@example.com", 'password' => 'Password123!'])->assertBadRequest();
    }

    #[Test]
    #[TestWith(['/login?x=a%00b'])]
    #[TestWith(['/admin/login?x=a%00b'])]
    public function it_never_redirects_a_page_with_a_null_character_in_its_url(string $url): void
    {
        $this->get($url)->assertBadRequest();
        $this->get($url)->assertBadRequest();
    }

    #[Test]
    public function it_lets_an_allowed_origin_read_the_refusal(): void
    {
        config(['cors.allowed_origins' => ['https://app.example.com']]);

        $this->withHeader('Origin', 'https://app.example.com')
            ->postJson('/api/v1/auth/login', ['email' => 'ann@example.com', 'password' => "pass\0word"])
            ->assertUnprocessable()
            ->assertHeader('Access-Control-Allow-Origin', 'https://app.example.com');
    }

    #[Test]
    public function the_token_endpoint_does_not_fail_on_a_null_character(): void
    {
        foreach (['client_id', 'client_secret', 'username', 'password', 'code', 'refresh_token', 'scope'] as $field) {
            foreach (['password', 'authorization_code', 'refresh_token', 'client_credentials'] as $grant) {
                $application = $this->createOAuthApplication();
                $response = $this->post('/oauth/token', [$field => "a\0b"] + [
                    'grant_type' => $grant,
                    'client_id' => $application->client_id,
                    'client_secret' => $application->client_secret,
                    'username' => 'ann@example.com',
                    'password' => 'Password123!',
                    'code' => 'code',
                    'refresh_token' => 'token',
                    'redirect_uri' => $application->redirect_uris[0] ?? 'https://example.com/callback',
                ]);

                $this->assertContains($response->getStatusCode(), [400, 401], "{$grant} {$field}: {$response->getContent()}");
            }
        }
    }

    #[Test]
    public function it_accepts_other_unusual_text(): void
    {
        $user = $this->createApiUser(['organization_id' => $this->createOrganization()->id]);
        $bio = "Line one\nLine two\t\u{1F600} \\u0000";

        $this->actingAs($user, 'api')->putJson('/api/v1/profile', ['profile' => ['bio' => $bio]])->assertOk();

        $this->assertSame($bio, $user->fresh()->profile['bio']);
    }
}
