<?php

namespace Tests\Integration\Migration;

use App\Models\Application;
use App\Models\CustomRole;
use App\Models\Organization;
use App\Models\User;
use App\Services\Auth0\Auth0Client;
use App\Services\Auth0\DTOs\Auth0ClientDTO;
use App\Services\Auth0\DTOs\Auth0OrganizationDTO;
use App\Services\Auth0\DTOs\Auth0RoleDTO;
use App\Services\Auth0\DTOs\Auth0UserDTO;
use App\Services\Auth0\Migration\Auth0MigrationService;
use App\Services\Auth0\Migration\MigrationPlan;
use App\Services\Auth0\Migration\MigrationResult;
use Mockery;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class Auth0RollbackTest extends IntegrationTestCase
{
    private Organization $target;

    protected function setUp(): void
    {
        parent::setUp();

        $this->target = Organization::factory()->create();
        User::factory()->create(['organization_id' => $this->target->id]);
        Application::factory()->create(['organization_id' => $this->target->id]);
        CustomRole::factory()->create(['organization_id' => $this->target->id]);
    }

    #[Test]
    public function it_removes_everything_a_migration_into_an_organization_created(): void
    {
        $before = $this->recordIds();
        $result = $this->migrate($this->target);
        $this->assertSame(1, $result->roles->successful);
        $this->assertSame(1, $result->applications->successful);
        $this->assertSame(1, $result->users->successful);

        $this->service($this->target)->rollback($result);

        $this->assertSame($before, $this->recordIds());
    }

    #[Test]
    public function it_removes_everything_a_tenant_wide_migration_created(): void
    {
        $before = $this->recordIds();
        $result = $this->migrate(null);
        $this->assertSame(1, $result->organizations->successful);
        $this->assertSame(1, $result->users->successful);

        $this->service(null)->rollback($result);

        $this->assertSame($before, $this->recordIds());
    }

    #[Test]
    public function it_lets_the_migration_run_again(): void
    {
        $this->service($this->target)->rollback($this->migrate($this->target));

        $again = $this->migrate($this->target);

        $this->assertFalse($again->hasFailures());
        $this->assertSame(3, $again->getSuccessCount());
    }

    private function migrate(?Organization $target): MigrationResult
    {
        return $this->service($target)->migrate(new MigrationPlan(
            organizations: [Auth0OrganizationDTO::fromArray(['id' => 'org_1', 'name' => 'acme', 'display_name' => 'Acme Inc'])],
            roles: [Auth0RoleDTO::fromArray(['id' => 'rol_1', 'name' => 'Support', 'permissions' => [['permission_name' => 'read:users']]])],
            applications: [Auth0ClientDTO::fromArray(['client_id' => 'client-1', 'name' => 'Portal', 'app_type' => 'regular_web', 'callbacks' => ['https://portal.example.com/cb']])],
            users: [Auth0UserDTO::fromArray(['user_id' => 'auth0|1', 'email' => 'imported@example.com', 'name' => 'Imported', 'email_verified' => true, 'identities' => []])],
        ));
    }

    private function service(?Organization $target): Auth0MigrationService
    {
        return new Auth0MigrationService(Mockery::mock(Auth0Client::class), $target);
    }

    /**
     * @return array<string, array<int, int>>
     */
    private function recordIds(): array
    {
        return [
            'organizations' => Organization::withTrashed()->orderBy('id')->pluck('id')->all(),
            'users' => User::withTrashed()->orderBy('id')->pluck('id')->all(),
            'applications' => Application::orderBy('id')->pluck('id')->all(),
            'roles' => CustomRole::withTrashed()->orderBy('id')->pluck('id')->all(),
        ];
    }
}
