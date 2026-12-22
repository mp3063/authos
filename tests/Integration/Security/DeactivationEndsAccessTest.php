<?php

namespace Tests\Integration\Security;

use App\Models\Application;
use App\Models\Organization;
use App\Models\SSOSession;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Once;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Token;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class DeactivationEndsAccessTest extends IntegrationTestCase
{
    #[Test]
    public function it_revokes_tokens_and_sso_sessions_when_a_user_is_deactivated(): void
    {
        $user = $this->activeUser();
        $credentials = $this->credentialsFor($user);

        $user->update(['is_active' => false]);

        $this->assertRevoked($user, $credentials);
    }

    #[Test]
    public function it_revokes_tokens_when_a_user_is_deleted(): void
    {
        $user = $this->activeUser();
        $credentials = $this->credentialsFor($user);

        $user->delete();

        $this->assertRevoked($user, $credentials);
    }

    #[Test]
    public function it_keeps_tokens_when_other_fields_change(): void
    {
        $user = $this->activeUser();
        $credentials = $this->credentialsFor($user);

        $user->update(['name' => 'Renamed']);

        $this->assertSame(2, DB::table('oauth_access_tokens')->where('user_id', $user->id)->where('revoked', false)->count());
        $this->assertFalse($credentials['personal']->fresh()->revoked);
        $this->assertNull($credentials['session']->fresh()->logged_out_at);
    }

    #[Test]
    public function it_refuses_an_api_request_from_a_user_deactivated_before_the_deploy(): void
    {
        $user = $this->activeUser();
        $bearer = $user->createToken('personal')->accessToken;

        DB::table('users')->where('id', $user->id)->update(['is_active' => false]);

        $this->withToken($bearer)->getJson('/api/v1/profile')
            ->assertForbidden()
            ->assertJson(['error' => 'account_inactive']);
    }

    #[Test]
    public function it_keeps_old_tokens_revoked_after_reactivation(): void
    {
        $user = $this->activeUser();
        $bearer = $user->createToken('personal')->accessToken;

        $user->update(['is_active' => false]);
        $user->update(['is_active' => true]);

        $this->withToken($bearer)->getJson('/api/v1/profile')->assertUnauthorized();
    }

    #[Test]
    public function it_refuses_the_panel_to_an_inactive_admin(): void
    {
        $owner = $this->createUser(['is_active' => false], 'Organization Owner', 'web');

        $this->actingAs($owner, 'web')->get('/admin')->assertForbidden();
    }

    #[Test]
    public function it_refuses_api_requests_of_a_deactivated_organizations_member(): void
    {
        $user = $this->activeUser();
        $bearer = $user->createToken('personal')->accessToken;

        DB::table('organizations')->where('id', $user->organization_id)->update(['is_active' => false]);

        $this->withToken($bearer)->getJson('/api/v1/profile')
            ->assertForbidden()
            ->assertJson(['error' => 'account_inactive']);
    }

    #[Test]
    public function it_revokes_member_tokens_when_an_organization_is_deactivated(): void
    {
        $user = $this->activeUser();
        $credentials = $this->credentialsFor($user);

        $user->organization->update(['is_active' => false]);

        $this->assertRevoked($user, $credentials);
    }

    #[Test]
    public function it_refuses_api_requests_of_a_deleted_organizations_member(): void
    {
        $user = $this->activeUser();
        $bearer = $user->createToken('personal')->accessToken;

        DB::table('organizations')->where('id', $user->organization_id)->update(['deleted_at' => now()]);

        $this->withToken($bearer)->getJson('/api/v1/profile')
            ->assertForbidden()
            ->assertJson(['error' => 'account_inactive']);
    }

    #[Test]
    public function it_revokes_member_tokens_when_an_organization_is_deleted(): void
    {
        $user = $this->activeUser();
        $credentials = $this->credentialsFor($user);

        $user->organization->delete();

        $this->assertRevoked($user, $credentials);
    }

    #[Test]
    public function it_refuses_password_login_for_a_member_of_a_deactivated_organization(): void
    {
        $user = $this->activeUser();
        $user->organization->update(['is_active' => false]);

        $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'password123'])
            ->assertForbidden()
            ->assertJson(['error' => 'account_inactive']);
    }

    #[Test]
    public function it_refuses_refresh_for_a_member_of_a_deactivated_organization(): void
    {
        $user = $this->activeUser();
        $credentials = $this->credentialsFor($user);

        DB::table('organizations')->where('id', $user->organization_id)->update(['is_active' => false]);

        $this->refreshWith($credentials)->assertStatus(400)->assertJson(['error' => 'invalid_grant']);
    }

    #[Test]
    public function it_refuses_the_password_grant_for_a_member_of_a_deactivated_organization(): void
    {
        $user = $this->activeUser();
        $input = [
            'grant_type' => 'password',
            'client_id' => $this->applicationFor($user)->client_id,
            'client_secret' => 'password-client-secret',
            'username' => $user->email,
            'password' => 'password123',
        ];
        $this->postJson('/oauth/token', $input)->assertOk();
        DB::table('organizations')->where('id', $user->organization_id)->update(['is_active' => false]);
        Once::flush();

        $this->postJson('/oauth/token', $input)->assertClientError();
    }

    #[Test]
    public function it_refuses_panel_access_for_a_member_of_a_deactivated_organization(): void
    {
        $owner = $this->createUser([], 'Organization Owner', 'web');
        DB::table('organizations')->where('id', $owner->organization_id)->update(['is_active' => false]);

        $this->actingAs($owner->fresh(), 'web')->get('/admin')->assertForbidden();
    }

    #[Test]
    public function it_keeps_super_admin_access_regardless_of_organization(): void
    {
        $superAdmin = $this->createSuperAdmin();
        $bearer = $superAdmin->createToken('personal')->accessToken;

        DB::table('organizations')->where('id', $superAdmin->organization_id)->update(['is_active' => false]);

        $this->withToken($bearer)->getJson('/api/v1/profile')->assertOk();
    }

    #[Test]
    public function it_refuses_client_credentials_for_a_deactivated_organization(): void
    {
        $application = $this->clientCredentialsApplication();
        $this->requestClientToken($application)->assertOk();

        $application->organization->update(['is_active' => false]);

        $this->requestClientToken($application)->assertUnauthorized()->assertJson(['error' => 'invalid_client']);
    }

    #[Test]
    public function it_revokes_client_credentials_tokens_when_an_organization_is_deactivated(): void
    {
        $application = $this->clientCredentialsApplication();
        $other = $this->clientCredentialsApplication();
        $this->requestClientToken($application)->assertOk();
        $this->requestClientToken($other)->assertOk();

        $application->organization->update(['is_active' => false]);

        $this->assertTrue((bool) DB::table('oauth_access_tokens')->where('client_id', $application->passport_client_id)->value('revoked'));
        $this->assertFalse((bool) DB::table('oauth_access_tokens')->where('client_id', $other->passport_client_id)->value('revoked'));
    }

    #[Test]
    public function it_restores_client_credentials_after_reactivation(): void
    {
        $application = $this->clientCredentialsApplication();
        $disabled = $this->clientCredentialsApplication(['organization_id' => $application->organization_id, 'is_active' => false]);

        $application->organization->update(['is_active' => false]);
        $application->organization->update(['is_active' => true]);

        $this->requestClientToken($application)->assertOk();
        $this->requestClientToken($disabled)->assertUnauthorized();
    }

    #[Test]
    public function it_refuses_the_clients_of_an_organization_deactivated_before_the_deploy(): void
    {
        $application = $this->clientCredentialsApplication();
        $other = $this->clientCredentialsApplication();
        DB::table('organizations')->where('id', $application->organization_id)->update(['is_active' => false]);

        (require database_path('migrations/2026_12_21_200619_revoke_clients_of_inactive_organizations.php'))->up();

        $this->requestClientToken($application)->assertUnauthorized();
        $this->requestClientToken($other)->assertOk();
    }

    #[Test]
    public function it_revokes_and_deactivates_members_when_an_organization_is_force_deleted(): void
    {
        $user = $this->activeUser();
        $credentials = $this->credentialsFor($user);
        $superAdmin = $this->createSuperAdmin(['organization_id' => $user->organization_id]);

        $user->organization->forceDelete();

        $user->refresh();
        $this->assertNull($user->organization_id);
        $this->assertFalse((bool) $user->is_active);
        $this->assertTrue((bool) $superAdmin->fresh()->is_active);
        $this->assertRevoked($user, $credentials);
    }

    #[Test]
    public function it_deletes_web_sessions_and_the_remember_token_when_a_user_is_deactivated(): void
    {
        config(['session.driver' => 'database']);
        $user = $this->activeUser();
        $user->forceFill(['remember_token' => 'remember-me'])->saveQuietly();
        $this->webSessionFor($user);

        $user->update(['is_active' => false]);

        $this->assertDatabaseMissing('sessions', ['user_id' => $user->id]);
        $this->assertNull($user->fresh()->remember_token);
    }

    #[Test]
    public function it_does_not_restore_a_web_session_after_reactivation(): void
    {
        config(['session.driver' => 'database']);
        $user = $this->activeUser();
        $sessionId = $this->webSessionFor($user);
        $this->visitAccountWith($sessionId)->assertOk();

        $user->update(['is_active' => false]);
        $user->update(['is_active' => true]);

        $this->visitAccountWith($sessionId)->assertRedirect('/login');
    }

    #[Test]
    public function it_ends_member_web_sessions_when_an_organization_is_deactivated_but_keeps_the_acting_admins(): void
    {
        config(['session.driver' => 'database']);
        $user = $this->activeUser();
        $superAdmin = $this->createSuperAdmin(['organization_id' => $user->organization_id]);
        $superAdmin->forceFill(['remember_token' => 'remember-me'])->saveQuietly();
        $this->webSessionFor($user);
        $this->webSessionFor($superAdmin);

        $user->organization->update(['is_active' => false]);

        $this->assertDatabaseMissing('sessions', ['user_id' => $user->id]);
        $this->assertDatabaseHas('sessions', ['user_id' => $superAdmin->id]);
        $this->assertSame('remember-me', $superAdmin->fresh()->remember_token);
    }

    #[Test]
    public function it_keeps_the_acting_admins_session(): void
    {
        config(['session.driver' => 'database']);
        $user = $this->activeUser();
        $admin = $this->createUser(['organization_id' => $user->organization_id], 'Organization Admin', 'web');
        $this->webSessionFor($user);
        $sessionId = $this->webSessionFor($admin);

        $user->update(['is_active' => false]);

        $this->visitAccountWith($sessionId)->assertOk();
    }

    private function webSessionFor(User $user): string
    {
        $sessionId = Str::random(40);
        $attributes = [auth()->guard('web')->getName() => $user->id];

        DB::table('sessions')->insert([
            'id' => $sessionId,
            'user_id' => $user->id,
            'payload' => base64_encode(config('session.serialization') === 'json' ? json_encode($attributes) : serialize($attributes)),
            'last_activity' => now()->timestamp,
        ]);

        return $sessionId;
    }

    private function visitAccountWith(string $sessionId): TestResponse
    {
        auth()->forgetGuards();
        app('session')->forgetDrivers();
        app()->forgetInstance('session.store');

        return $this->withCookie(config('session.cookie'), $sessionId)->get('/account/connections');
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    private function clientCredentialsApplication(array $attributes = []): Application
    {
        return Application::factory()->create([
            'organization_id' => Organization::factory()->create()->id,
            'allowed_grant_types' => ['client_credentials'],
            'scopes' => [],
            'client_secret' => 'client-credentials-secret',
            ...$attributes,
        ]);
    }

    private function requestClientToken(Application $application): TestResponse
    {
        Once::flush();

        return $this->postJson('/oauth/token', [
            'grant_type' => 'client_credentials',
            'client_id' => $application->client_id,
            'client_secret' => 'client-credentials-secret',
        ]);
    }

    private function activeUser(): User
    {
        return User::factory()->create([
            'password' => Hash::make('password123'),
            'email_verified_at' => now(),
            'is_active' => true,
        ]);
    }

    private function applicationFor(User $user): Application
    {
        $application = Application::factory()->create([
            'organization_id' => $user->organization_id,
            'allowed_grant_types' => ['password', 'refresh_token'],
            'client_secret' => 'password-client-secret',
        ]);
        $user->applications()->attach($application->id, ['granted_at' => now()]);

        return $application;
    }

    /**
     * @return array{client_id: string, refresh_token: string, personal: Token, session: SSOSession}
     */
    private function credentialsFor(User $user): array
    {
        $application = $this->applicationFor($user);
        $response = $this->postJson('/oauth/token', [
            'grant_type' => 'password',
            'client_id' => $application->client_id,
            'client_secret' => 'password-client-secret',
            'username' => $user->email,
            'password' => 'password123',
            'scope' => '',
        ]);
        $response->assertOk();

        return [
            'client_id' => $application->client_id,
            'refresh_token' => $response->json('refresh_token'),
            'personal' => $user->createToken('personal')->token,
            'session' => SSOSession::factory()->create(['user_id' => $user->id, 'application_id' => $application->id]),
        ];
    }

    private function refreshWith(array $credentials): TestResponse
    {
        return $this->postJson('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $credentials['client_id'],
            'client_secret' => 'password-client-secret',
            'refresh_token' => $credentials['refresh_token'],
            'scope' => '',
        ]);
    }

    /**
     * @param  array{refresh_token: string, personal: Token, session: SSOSession}  $credentials
     */
    private function assertRevoked(User $user, array $credentials): void
    {
        $this->assertSame(0, DB::table('oauth_access_tokens')->where('user_id', $user->id)->where('revoked', false)->count());
        $this->assertTrue($credentials['personal']->fresh()->revoked);
        $this->assertFalse(SSOSession::whereKey($credentials['session']->id)->active()->exists());
        $this->assertSame(0, DB::table('oauth_refresh_tokens')->where('revoked', false)
            ->whereIn('access_token_id', DB::table('oauth_access_tokens')->where('user_id', $user->id)->select('id'))->count());
        $this->refreshWith($credentials)->assertClientError();
    }
}
