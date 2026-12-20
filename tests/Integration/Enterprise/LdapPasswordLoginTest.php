<?php

namespace Tests\Integration\Enterprise;

use App\Models\LdapConfiguration;
use App\Models\Organization;
use App\Models\User;
use App\Services\LdapAuthService;
use Illuminate\Support\Facades\Hash;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class LdapPasswordLoginTest extends IntegrationTestCase
{
    private Organization $organization;

    private LdapConfiguration $config;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create();
        $this->config = LdapConfiguration::factory()->create(['organization_id' => $this->organization->id, 'is_active' => true]);
    }

    #[Test]
    public function it_signs_in_an_ldap_user_with_the_directory_password(): void
    {
        $user = $this->ldapUser();
        $this->mock(LdapAuthService::class)->shouldReceive('authenticateUser')
            ->once()
            ->withArgs(fn (string $username, string $password, LdapConfiguration $config) => $username === $user->email && $password === 'directory-password' && $config->is($this->config))
            ->andReturn($user);

        $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'directory-password'])
            ->assertOk()
            ->assertJsonStructure(['access_token']);
    }

    #[Test]
    public function it_never_uses_ldap_for_a_local_password_user(): void
    {
        $user = User::factory()->create(['organization_id' => $this->organization->id, 'password' => Hash::make('local-password')]);
        $this->mock(LdapAuthService::class)->shouldNotReceive('authenticateUser');

        $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'directory-password'])->assertUnauthorized();
    }

    #[Test]
    public function it_records_a_failed_ldap_password_for_lockout(): void
    {
        $user = $this->ldapUser();
        $this->mock(LdapAuthService::class)->shouldReceive('authenticateUser')->once()->andReturn(null);

        $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'wrong'])->assertUnauthorized();

        $this->assertDatabaseHas('failed_login_attempts', ['email' => $user->email, 'failure_reason' => 'invalid_credentials']);
    }

    #[Test]
    public function it_ignores_an_inactive_ldap_configuration(): void
    {
        $user = $this->ldapUser();
        $this->config->update(['is_active' => false]);
        $this->mock(LdapAuthService::class)->shouldNotReceive('authenticateUser');

        $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'directory-password'])->assertUnauthorized();
    }

    #[Test]
    public function it_refuses_a_directory_answer_for_another_user(): void
    {
        $user = $this->ldapUser();
        $other = User::factory()->create(['organization_id' => $this->organization->id]);
        $this->mock(LdapAuthService::class)->shouldReceive('authenticateUser')->once()->andReturn($other);

        $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'directory-password'])->assertUnauthorized();
    }

    #[Test]
    public function it_escapes_the_username_in_the_ldap_filter(): void
    {
        $filter = LdapAuthService::userFilter('mail', '*)(uid=*', '(objectClass=person)');

        $this->assertSame('(&(mail=\2a\29\28uid=\2a)(objectClass=person))', $filter);
    }

    private function ldapUser(): User
    {
        return User::factory()->create([
            'organization_id' => $this->organization->id,
            'ldap_configuration_id' => $this->config->id,
        ]);
    }
}
