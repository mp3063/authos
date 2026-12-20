<?php

namespace Tests\Integration\OAuth;

use App\Models\Application;
use App\Models\Organization;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Passport;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ApplicationGrantEnforcementTest extends IntegrationTestCase
{
    #[Test]
    public function it_refuses_client_credentials_when_not_allowed(): void
    {
        $application = $this->application(['authorization_code']);

        $this->clientCredentials($application, 'read')
            ->assertStatus(400)
            ->assertJson(['error' => 'unauthorized_client']);
    }

    #[Test]
    public function it_allows_client_credentials_when_allowed(): void
    {
        $application = $this->application(['client_credentials']);

        $this->clientCredentials($application, 'read')->assertOk()->assertJsonStructure(['access_token']);
    }

    #[Test]
    public function it_leaves_a_scope_outside_the_applications_scopes_out_of_the_token(): void
    {
        $application = $this->application(['client_credentials'], ['read']);

        $token = $this->clientCredentials($application, 'read write')->assertOk()->json('access_token');

        $this->assertSame(['read'], $this->tokenScopes($token));
    }

    #[Test]
    public function it_allows_any_scope_when_the_application_lists_none(): void
    {
        $application = $this->application(['client_credentials'], []);

        $token = $this->clientCredentials($application, 'write')->assertOk()->json('access_token');

        $this->assertSame(['write'], $this->tokenScopes($token));
    }

    #[Test]
    public function it_lets_an_authorization_code_application_refresh(): void
    {
        $application = $this->application(['authorization_code']);

        $client = Passport::client()->newQuery()->findOrFail($application->passport_client_id);

        $this->assertTrue($client->hasGrantType('authorization_code'));
        $this->assertTrue($client->hasGrantType('refresh_token'));
        $this->assertFalse($client->hasGrantType('client_credentials'));
    }

    #[Test]
    public function it_syncs_grant_types_and_scopes_when_the_application_changes(): void
    {
        $application = $this->application(['authorization_code'], ['openid']);

        $application->update(['allowed_grant_types' => ['client_credentials'], 'scopes' => ['read']]);

        $client = Passport::client()->newQuery()->findOrFail($application->passport_client_id);
        $this->assertTrue($client->hasGrantType('client_credentials'));
        $this->assertFalse($client->hasGrantType('authorization_code'));
        $this->assertTrue($client->hasScope('read'));
        $this->assertFalse($client->hasScope('write'));
    }

    #[Test]
    public function it_keeps_the_authorization_code_flow_for_an_application_without_grant_types(): void
    {
        $application = $this->application([]);

        $client = Passport::client()->newQuery()->findOrFail($application->passport_client_id);

        $this->assertTrue($client->hasGrantType('authorization_code'));
        $this->assertTrue($client->hasGrantType('refresh_token'));
        $this->assertFalse($client->hasGrantType('client_credentials'));
    }

    #[Test]
    public function it_refuses_to_clear_an_applications_grant_types_through_the_api(): void
    {
        $application = $this->application(['authorization_code']);
        $admin = $this->createApiOrganizationAdmin(['organization_id' => $application->organization_id]);

        $this->actingAsApiUserWithToken($admin)
            ->putJson("/api/v1/applications/{$application->id}", ['allowed_grant_types' => []])
            ->assertUnprocessable()
            ->assertJsonValidationErrors('allowed_grant_types');
    }

    /**
     * @param  array<int, string>  $grantTypes
     * @param  ?array<int, string>  $scopes
     */
    private function application(array $grantTypes, ?array $scopes = null): Application
    {
        return Application::factory()->create([
            'organization_id' => Organization::factory()->create()->id,
            'allowed_grant_types' => $grantTypes,
            'scopes' => $scopes,
        ]);
    }

    private function clientCredentials(Application $application, string $scope): TestResponse
    {
        return $this->postJson('/oauth/token', [
            'grant_type' => 'client_credentials',
            'client_id' => $application->client_id,
            'client_secret' => $application->plainSecret,
            'scope' => $scope,
        ]);
    }

    /**
     * @return array<int, string>
     */
    private function tokenScopes(string $jwt): array
    {
        return json_decode(base64_decode(strtr(explode('.', $jwt)[1], '-_', '+/')), true)['scopes'];
    }
}
