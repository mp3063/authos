<?php

namespace Tests\Integration\Security;

use App\Models\SSOSession;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Client;
use Laravel\Passport\Token;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class DeactivationEndsAccessTest extends IntegrationTestCase
{
    private Client $passwordClient;

    protected function setUp(): void
    {
        parent::setUp();

        $this->passwordClient = Client::create([
            'name' => 'Password Grant Client',
            'secret' => 'password-client-secret',
            'redirect' => '',
            'personal_access_client' => false,
            'password_client' => true,
            'revoked' => false,
        ]);
    }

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

        $this->refreshWith($credentials['refresh_token'])->assertStatus(400)->assertJson(['error' => 'invalid_grant']);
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

    private function activeUser(): User
    {
        return User::factory()->create([
            'password' => Hash::make('password123'),
            'email_verified_at' => now(),
            'is_active' => true,
        ]);
    }

    /**
     * @return array{refresh_token: string, personal: Token, session: SSOSession}
     */
    private function credentialsFor(User $user): array
    {
        $response = $this->postJson('/oauth/token', [
            'grant_type' => 'password',
            'client_id' => $this->passwordClient->id,
            'client_secret' => 'password-client-secret',
            'username' => $user->email,
            'password' => 'password123',
            'scope' => '',
        ]);
        $response->assertOk();

        return [
            'refresh_token' => $response->json('refresh_token'),
            'personal' => $user->createToken('personal')->token,
            'session' => SSOSession::factory()->create(['user_id' => $user->id]),
        ];
    }

    private function refreshWith(string $refreshToken): TestResponse
    {
        return $this->postJson('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $this->passwordClient->id,
            'client_secret' => 'password-client-secret',
            'refresh_token' => $refreshToken,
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
        $this->assertNotNull($credentials['session']->fresh()->logged_out_at);
        $this->refreshWith($credentials['refresh_token'])->assertStatus(400)->assertJson(['error' => 'invalid_grant']);
    }
}
