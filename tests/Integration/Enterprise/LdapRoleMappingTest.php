<?php

namespace Tests\Integration\Enterprise;

use App\Models\LdapConfiguration;
use App\Models\Organization;
use App\Models\Role;
use App\Models\User;
use App\Services\Ldap\LdapUserMapper;
use Database\Seeders\RolePermissionSeeder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\PermissionRegistrar;
use Tests\Integration\IntegrationTestCase;

class LdapRoleMappingTest extends IntegrationTestCase
{
    private Organization $organization;

    private LdapUserMapper $mapper;

    protected function setUp(): void
    {
        parent::setUp();

        $this->seed(RolePermissionSeeder::class);
        $this->organization = Organization::factory()->create();
        $this->mapper = app(LdapUserMapper::class);
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
    }

    #[Test]
    public function it_does_not_grant_a_global_role_from_an_ldap_group(): void
    {
        $user = $this->mapper->map($this->ldapEntry('mallory@example.com'), $this->organization);

        $this->mapper->assignRolesFromGroups($user, $this->ldapEntry('mallory@example.com'), ['cn=admins,dc=example,dc=com' => 'Super Admin']);

        $this->assertFalse($user->fresh()->isSuperAdmin());
        $this->assertSame(0, DB::table('model_has_roles')->where('model_id', $user->id)->count());
    }

    #[Test]
    public function it_grants_the_organizations_own_role_under_its_team(): void
    {
        $user = $this->mapper->map($this->ldapEntry('alice@example.com'), $this->organization);

        $this->mapper->assignRolesFromGroups($user, $this->ldapEntry('alice@example.com'), ['cn=admins,dc=example,dc=com' => 'Organization Admin']);

        $roleId = Role::where('name', 'Organization Admin')->where('organization_id', $this->organization->id)->value('id');
        $this->assertDatabaseHas('model_has_roles', [
            'model_id' => $user->id,
            'role_id' => $roleId,
            'organization_id' => $this->organization->id,
        ]);
        $this->assertSame(1, DB::table('model_has_roles')->where('model_id', $user->id)->count());
        $this->assertTrue($user->fresh()->hasOrganizationPermission('users.create'));
        $this->assertNull(app(PermissionRegistrar::class)->getPermissionsTeamId());
    }

    #[Test]
    public function it_keeps_an_existing_members_password_on_sync(): void
    {
        $owner = User::factory()->create([
            'email' => 'owner@example.com',
            'organization_id' => $this->organization->id,
            'password' => Hash::make('owner-secret'),
        ]);

        $this->mapper->map($this->ldapEntry('owner@example.com'), $this->organization);

        $this->assertTrue(Hash::check('owner-secret', $owner->fresh()->password));
    }

    #[Test]
    public function it_sets_a_random_password_for_a_new_ldap_user(): void
    {
        $user = $this->mapper->map($this->ldapEntry('new@example.com'), $this->organization);

        $this->assertTrue($user->wasRecentlyCreated);
        $this->assertNotEmpty($user->fresh()->password);
    }

    #[Test]
    public function it_marks_only_users_it_creates_with_the_ldap_configuration(): void
    {
        $config = LdapConfiguration::factory()->create(['organization_id' => $this->organization->id]);
        $existing = User::factory()->create(['email' => 'local@example.com', 'organization_id' => $this->organization->id]);

        $created = $this->mapper->map($this->ldapEntry('directory@example.com'), $this->organization, null, $config->id);
        $this->mapper->map($this->ldapEntry('local@example.com'), $this->organization, null, $config->id);

        $this->assertSame($config->id, $created->fresh()->ldap_configuration_id);
        $this->assertNull($existing->fresh()->ldap_configuration_id);
    }

    private function ldapEntry(string $email): array
    {
        return [
            'mail' => ['count' => 1, 0 => $email],
            'displayname' => ['count' => 1, 0 => 'LDAP User'],
            'memberof' => ['count' => 1, 0 => 'cn=admins,dc=example,dc=com'],
        ];
    }
}
