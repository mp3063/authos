<?php

namespace Tests\Integration\Migration;

use App\Models\Organization;
use App\Models\User;
use App\Services\Auth0\DTOs\Auth0UserDTO;
use App\Services\Auth0\Migration\Importers\UserImporter;
use Illuminate\Support\Facades\Hash;
use PHPUnit\Framework\Attributes\Test;
use PragmaRX\Google2FA\Google2FA;
use Tests\Integration\IntegrationTestCase;

class MigratedMfaUserSignInTest extends IntegrationTestCase
{
    private User $user;

    protected function setUp(): void
    {
        parent::setUp();

        (new UserImporter(UserImporter::STRATEGY_LAZY, Organization::factory()->create()))->import([Auth0UserDTO::fromArray([
            'user_id' => 'auth0|1',
            'email' => 'migrated@example.com',
            'name' => 'Migrated',
            'email_verified' => true,
            'app_metadata' => ['mfa_enabled' => true],
            'identities' => [],
        ])]);

        $this->user = User::forEmail('migrated@example.com')->sole();
        $this->user->update(['password' => Hash::make('password123')]);
    }

    #[Test]
    public function it_gets_only_a_setup_token_before_enrolling(): void
    {
        $this->user->update(['profile' => []]);

        $this->postJson('/api/v1/auth/login', ['email' => $this->user->email, 'password' => 'password123'])
            ->assertForbidden()
            ->assertJsonPath('error', 'mfa_setup_required')
            ->assertJsonMissingPath('access_token');
    }

    #[Test]
    public function it_gets_no_web_session_before_enrolling(): void
    {
        $this->post('/login', ['email' => $this->user->email, 'password' => 'password123'])->assertRedirect('/mfa/setup');

        $this->assertGuest('web');
    }

    #[Test]
    public function it_is_free_to_manage_mfa_once_enrolled(): void
    {
        $setupToken = $this->postJson('/api/v1/auth/login', ['email' => $this->user->email, 'password' => 'password123'])->json('setup_token');
        $secret = $this->withToken($setupToken)->postJson('/api/v1/mfa/setup/totp')->assertOk()->json('data.secret');

        $this->withToken($setupToken)
            ->postJson('/api/v1/mfa/verify/totp', ['code' => (new Google2FA)->getCurrentOtp($secret)])
            ->assertOk();

        $this->assertTrue($this->user->fresh()->hasMfaEnabled());
        $this->assertFalse($this->user->fresh()->mfa_setup_required);
    }
}
