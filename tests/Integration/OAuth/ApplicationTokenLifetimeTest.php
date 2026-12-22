<?php

namespace Tests\Integration\OAuth;

use App\Models\Application;
use App\Models\Organization;
use App\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ApplicationTokenLifetimeTest extends IntegrationTestCase
{
    #[Test]
    public function it_issues_access_tokens_with_the_applications_lifetime(): void
    {
        $application = $this->application(['token_lifetime' => 600]);

        $this->assertEqualsWithDelta(600, $this->clientCredentials($application)->json('expires_in'), 2);
    }

    #[Test]
    public function it_falls_back_to_the_organizations_lifetime(): void
    {
        $organization = Organization::factory()->create(['settings' => ['oauth' => ['token_lifetime' => 900]]]);
        $application = $this->application([], $organization);

        $this->assertEqualsWithDelta(900, $this->clientCredentials($application)->json('expires_in'), 2);
    }

    #[Test]
    public function it_never_exceeds_the_global_lifetime(): void
    {
        $application = $this->application(['token_lifetime' => 60 * 60 * 24 * 365]);

        $this->assertEqualsWithDelta(60 * 60 * 24 * 15, $this->clientCredentials($application)->json('expires_in'), 2);
    }

    #[Test]
    public function it_applies_the_refresh_token_lifetime(): void
    {
        $application = $this->application(['refresh_token_lifetime' => 3600], grantTypes: ['password']);
        $user = User::factory()->create([
            'organization_id' => $application->organization_id,
            'password' => Hash::make('secret-password'),
        ]);
        $user->applications()->attach($application->id, ['granted_at' => now()]);

        $this->postJson('/oauth/token', [
            'grant_type' => 'password',
            'client_id' => $application->client_id,
            'client_secret' => $application->plainSecret,
            'username' => $user->email,
            'password' => 'secret-password',
            'scope' => '',
        ])->assertOk();

        $expiresAt = CarbonImmutable::parse(DB::table('oauth_refresh_tokens')->value('expires_at'));
        $this->assertEqualsWithDelta(now()->addSeconds(3600)->getTimestamp(), $expiresAt->getTimestamp(), 2);
    }

    /**
     * @param  array<string, int>  $lifetimes
     * @param  array<int, string>  $grantTypes
     */
    private function application(array $lifetimes, ?Organization $organization = null, array $grantTypes = ['client_credentials']): Application
    {
        return Application::factory()->create([
            'organization_id' => ($organization ?? Organization::factory()->create())->id,
            'allowed_grant_types' => $grantTypes,
            'settings' => ['client_type' => 'confidential', ...$lifetimes],
        ]);
    }

    private function clientCredentials(Application $application): TestResponse
    {
        return $this->postJson('/oauth/token', [
            'grant_type' => 'client_credentials',
            'client_id' => $application->client_id,
            'client_secret' => $application->plainSecret,
            'scope' => 'read',
        ])->assertOk();
    }
}
