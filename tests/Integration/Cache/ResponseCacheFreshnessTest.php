<?php

namespace Tests\Integration\Cache;

use App\Http\Middleware\ApiResponseCache;
use App\Models\Application;
use App\Models\CustomRole;
use App\Models\Role;
use App\Models\User;
use App\Models\Webhook;
use App\Services\UserRoleService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ResponseCacheFreshnessTest extends IntegrationTestCase
{
    private User $owner;

    private User $member;

    protected function setUp(): void
    {
        parent::setUp();

        config(['cache.default' => 'database']);
        $this->owner = $this->createApiOrganizationOwner();
        $this->member = User::factory()->create(['name' => 'Before', 'organization_id' => $this->owner->organization_id]);
    }

    #[Test]
    #[DataProvider('readers')]
    public function a_changed_user_shows_at_once(bool $asSuperAdmin): void
    {
        $reader = $asSuperAdmin ? $this->createApiSuperAdmin() : $this->owner;
        $this->assertRemembered($reader, "/api/v1/users/{$this->member->id}");

        $this->member->update(['name' => 'After']);

        $this->read($reader, "/api/v1/users/{$this->member->id}")->assertHeader('X-Cache', 'MISS')->assertJsonPath('data.name', 'After');
        $this->assertRemembered($reader, "/api/v1/users/{$this->member->id}");
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function readers(): array
    {
        return ['organization owner' => [false], 'super admin' => [true]];
    }

    #[Test]
    public function a_created_and_a_deleted_user_show_in_the_list_and_the_count(): void
    {
        $organization = "/api/v1/organizations/{$this->owner->organization_id}";
        $this->assertRemembered($this->owner, '/api/v1/users');
        $this->assertRemembered($this->owner, $organization);

        $created = User::factory()->create(['organization_id' => $this->owner->organization_id]);

        $this->assertContains($created->id, $this->read($this->owner, '/api/v1/users')->json('data.*.id'));
        $this->read($this->owner, $organization)->assertJsonPath('users_count', 3);

        $created->delete();

        $this->assertNotContains($created->id, $this->read($this->owner, '/api/v1/users')->json('data.*.id'));
        $this->read($this->owner, $organization)->assertJsonPath('users_count', 2);
    }

    #[Test]
    public function a_role_and_its_new_name_show_at_once(): void
    {
        $url = "/api/v1/users/{$this->member->id}";
        $role = Role::where('organization_id', $this->owner->organization_id)->where('guard_name', 'api')->where('name', 'User')->sole();
        $this->assertRemembered($this->owner, $url);

        app(UserRoleService::class)->assignRole($this->member, (string) $role->id);
        $this->read($this->owner, $url)->assertJsonPath('data.roles.0.name', 'User');

        $role->update(['name' => 'Reader']);
        $this->read($this->owner, $url)->assertJsonPath('data.roles.0.name', 'Reader');

        app(UserRoleService::class)->removeRole($this->member, (string) $role->id);
        $this->read($this->owner, $url)->assertJsonPath('data.roles', []);
    }

    #[Test]
    public function access_to_an_application_shows_at_once(): void
    {
        $url = "/api/v1/users/{$this->member->id}";
        $application = Application::factory()->create(['name' => 'Shop', 'organization_id' => $this->owner->organization_id]);
        $this->assertRemembered($this->owner, $url);

        $this->member->applications()->attach($application, ['granted_at' => now()]);
        $this->read($this->owner, $url)->assertJsonPath('data.applications.0.name', 'Shop');

        $application->update(['name' => 'Renamed']);
        $this->read($this->owner, $url)->assertJsonPath('data.applications.0.name', 'Renamed');

        $this->member->applications()->detach($application);
        $this->read($this->owner, $url)->assertJsonPath('data.applications', []);
    }

    #[Test]
    public function a_changed_organization_shows_at_once(): void
    {
        $url = "/api/v1/organizations/{$this->owner->organization_id}";
        $this->assertRemembered($this->owner, $url);

        $this->owner->organization->update(['name' => 'Renamed organization']);

        $this->read($this->owner, $url)->assertJsonPath('name', 'Renamed organization');
    }

    #[Test]
    public function a_changed_webhook_shows_at_once(): void
    {
        $webhook = Webhook::factory()->create(['name' => 'Before', 'organization_id' => $this->owner->organization_id]);
        $url = "/api/v1/webhooks/{$webhook->id}";
        $this->assertRemembered($this->owner, $url);
        $this->assertRemembered($this->owner, '/api/v1/webhooks');

        $webhook->update(['name' => 'After']);
        $this->read($this->owner, $url)->assertJsonPath('data.name', 'After');

        $webhook->delete();
        $this->read($this->owner, '/api/v1/webhooks')->assertJsonPath('data', []);
    }

    #[Test]
    public function a_change_in_another_organization_leaves_the_cache_alone(): void
    {
        $stranger = $this->createApiOrganizationOwner();
        $this->assertRemembered($this->owner, '/api/v1/users');

        $stranger->update(['name' => 'After']);

        $this->read($this->owner, '/api/v1/users')->assertHeader('X-Cache', 'HIT');
    }

    #[Test]
    public function both_organizations_notice_a_move(): void
    {
        $newOwner = $this->createApiOrganizationOwner();
        $this->assertRemembered($this->owner, '/api/v1/users');
        $this->assertRemembered($newOwner, '/api/v1/users');

        $this->member->update(['organization_id' => $newOwner->organization_id]);

        $this->assertNotContains($this->member->id, $this->read($this->owner, '/api/v1/users')->json('data.*.id'));
        $this->assertContains($this->member->id, $this->read($newOwner, '/api/v1/users')->json('data.*.id'));
    }

    #[Test]
    #[DataProvider('withdrawals')]
    public function a_withdrawn_custom_role_ends_the_access_to_cached_answers(string $withdrawal): void
    {
        $role = CustomRole::factory()->create(['organization_id' => $this->owner->organization_id, 'permissions' => ['users.read'], 'is_active' => true]);
        $this->member->customRoles()->attach($role, ['granted_at' => now()]);
        $this->assertRemembered($this->member, '/api/v1/users');

        $withdrawal === 'detached' ? $role->users()->detach($this->member->id) : $role->update(['is_active' => false]);

        $this->read($this->member, '/api/v1/users')->assertForbidden();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function withdrawals(): array
    {
        return ['taken from the user' => ['detached'], 'switched off' => ['disabled']];
    }

    #[Test]
    public function an_answer_built_while_the_data_changed_is_not_served_again(): void
    {
        $this->actingAsApiUserWithToken($this->owner);
        $middleware = app(ApiResponseCache::class);
        $request = Request::create('/api/v1/users');

        $middleware->handle($request, function (): JsonResponse {
            $this->member->update(['name' => 'After']);

            return response()->json(['name' => 'Before']);
        });
        $second = $middleware->handle($request, fn (): JsonResponse => response()->json(['name' => 'After']));

        $this->assertSame(['name' => 'After'], $second->getData(true));
    }

    #[Test]
    public function changes_leave_no_abandoned_answers_in_the_store(): void
    {
        $this->assertRemembered($this->owner, '/api/v1/users');
        $answers = DB::table('cache')->where('key', 'like', '%api_cache:%');
        $this->assertSame(1, $answers->count());

        $this->member->update(['name' => 'After']);
        $this->assertRemembered($this->owner, '/api/v1/users');

        $this->assertSame(1, $answers->count());
    }

    private function read(User $reader, string $url): TestResponse
    {
        return $this->actingAsApiUserWithToken($reader->fresh())->getJson($url);
    }

    private function assertRemembered(User $reader, string $url): void
    {
        $this->read($reader, $url)->assertOk();
        $this->read($reader, $url)->assertHeader('X-Cache', 'HIT');
    }
}
