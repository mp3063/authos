<?php

namespace Tests\Integration\Cache;

use App\Filament\Resources\PermissionResource\Pages\ListPermissions;
use App\Filament\Resources\RoleResource\Pages\EditRole;
use App\Filament\Resources\RoleResource\Pages\ListRoles;
use App\Filament\Resources\RoleResource\RelationManagers\PermissionsRelationManager;
use App\Filament\Resources\RoleResource\RelationManagers\UsersRelationManager;
use App\Http\Middleware\ApiResponseCache;
use App\Models\Application;
use App\Models\CustomRole;
use App\Models\Permission;
use App\Models\Role;
use App\Models\SSOSession;
use App\Models\User;
use App\Models\Webhook;
use App\Services\CacheInvalidationService;
use App\Services\SSO\SsoSessionManager;
use App\Services\UserRoleService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;
use Livewire\Livewire;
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
    #[DataProvider('panelChanges')]
    public function a_role_changed_on_its_page_in_the_panel_shows_at_once(string $change, string $path, mixed $expected): void
    {
        $url = "/api/v1/users/{$this->member->id}";
        $role = Role::create(['name' => 'Helper', 'guard_name' => 'web', 'organization_id' => $this->owner->organization_id]);
        $held = Permission::create(['name' => 'helpers.read', 'guard_name' => 'web', 'organization_id' => $this->owner->organization_id]);
        $other = Permission::create(['name' => 'helpers.update', 'guard_name' => 'web', 'organization_id' => $this->owner->organization_id]);
        $role->permissions()->attach($held);
        if ($change !== 'attach user') {
            app(UserRoleService::class)->assignRole($this->member, (string) $role->id);
        }
        $this->assertRemembered($this->owner, $url);

        $this->actingAs($this->createSuperAdmin(), 'web');
        $page = ['ownerRecord' => $role, 'pageClass' => EditRole::class];
        match ($change) {
            'attach user' => Livewire::test(UsersRelationManager::class, $page)->callTableAction('attach', data: ['recordId' => $this->member->id])->assertHasNoTableActionErrors(),
            'detach user' => Livewire::test(UsersRelationManager::class, $page)->callTableAction('detach', $this->member),
            'detach users' => Livewire::test(UsersRelationManager::class, $page)->callTableBulkAction('detach', [$this->member]),
            'attach permission' => Livewire::test(PermissionsRelationManager::class, $page)->callTableAction('attach', data: ['recordId' => [$other->id]]),
            'detach permission' => Livewire::test(PermissionsRelationManager::class, $page)->callTableAction('detach', $held),
            'detach permissions' => Livewire::test(PermissionsRelationManager::class, $page)->callTableBulkAction('detach', [$held]),
            'assign permission to roles' => Livewire::test(ListRoles::class)->callTableBulkAction('assign_permission', [$role], ['permission' => $other->id]),
            'assign to role' => Livewire::test(ListPermissions::class)->searchTable('helpers.update')->callTableAction('assign_to_role', $other, ['role' => $role->id]),
            'assign permissions to role' => Livewire::test(ListPermissions::class)->searchTable('helpers.update')->callTableBulkAction('assign_to_role', [$other], ['role' => $role->id]),
            'rename permission' => $held->update(['name' => 'helpers.renamed']),
        };

        $this->read($this->owner, $url)->assertJsonPath($path, $expected);
    }

    /**
     * @return array<string, array{string, string, mixed}>
     */
    public static function panelChanges(): array
    {
        $both = ['helpers.read', 'helpers.update'];

        return [
            'attach user' => ['attach user', 'data.roles.0.name', 'Helper'],
            'detach user' => ['detach user', 'data.roles', []],
            'detach users' => ['detach users', 'data.roles', []],
            'attach permission' => ['attach permission', 'data.permissions', $both],
            'detach permission' => ['detach permission', 'data.permissions', []],
            'detach permissions' => ['detach permissions', 'data.permissions', []],
            'assign permission to roles' => ['assign permission to roles', 'data.permissions', $both],
            'assign to role' => ['assign to role', 'data.permissions', $both],
            'assign permissions to role' => ['assign permissions to role', 'data.permissions', $both],
            'rename permission' => ['rename permission', 'data.permissions', ['helpers.renamed']],
        ];
    }

    #[Test]
    public function a_renamed_global_role_shows_in_every_organization(): void
    {
        $url = "/api/v1/users/{$this->member->id}";
        $role = Role::create(['name' => 'Global helper', 'guard_name' => 'api', 'organization_id' => null]);
        $this->member->roles()->attach($role, ['organization_id' => $this->owner->organization_id]);
        $this->assertRemembered($this->owner, $url);

        $role->update(['name' => 'Renamed helper']);

        $this->read($this->owner, $url)->assertJsonPath('data.roles.0.name', 'Renamed helper');
    }

    #[Test]
    public function webhook_deliveries_do_not_clear_the_cache(): void
    {
        $webhook = Webhook::factory()->create(['organization_id' => $this->owner->organization_id]);
        $this->assertRemembered($this->owner, '/api/v1/users');

        $webhook->incrementFailures();
        $webhook->resetFailureCount();
        $webhook->updateDeliveryStats(true, 120);
        $this->read($this->owner, '/api/v1/users')->assertHeader('X-Cache', 'HIT');

        $webhook->update(['is_active' => false, 'disabled_at' => now()]);
        $this->read($this->owner, '/api/v1/users')->assertHeader('X-Cache', 'MISS');
    }

    #[Test]
    #[DataProvider('userCreators')]
    public function an_answer_built_between_the_new_user_and_the_role_is_not_kept(string $url, array $data, int $status): void
    {
        $this->owner->organization->update(['settings' => ['allow_registration' => true]]);
        $during = null;
        Event::listen('eloquent.created: '.User::class, function () use (&$during): void {
            $during = app(CacheInvalidationService::class)->versionFor($this->owner);
        });
        $placeholders = ['{id}' => (string) $this->owner->organization_id, '{slug}' => $this->owner->organization->slug];
        $data = array_map(fn (mixed $value) => is_string($value) ? strtr($value, $placeholders) : $value, $data);
        if (isset($data['file'])) {
            $data['file'] = UploadedFile::fake()->createWithContent('users.csv', $data['file']);
        }

        $this->actingAsApiUserWithToken($this->owner)->post(strtr($url, $placeholders), $data, ['Accept' => 'application/json'])->assertStatus($status);

        $this->assertDatabaseHas('users', ['email' => 'new@example.com', 'organization_id' => $this->owner->organization_id]);
        $this->assertNotNull($during);
        $this->assertNotSame($during, app(CacheInvalidationService::class)->versionFor($this->owner));
    }

    /**
     * @return array<string, array{string, array<string, mixed>, int}>
     */
    public static function userCreators(): array
    {
        $person = ['name' => 'New', 'email' => 'new@example.com', 'password' => 'Correct-Horse-1', 'password_confirmation' => 'Correct-Horse-1'];

        return [
            'api' => ['/api/v1/users', [...$person, 'organization_id' => '{id}'], 201],
            'registration' => ['/api/v1/auth/register', [...$person, 'terms_accepted' => true, 'organization_slug' => '{slug}'], 201],
            'import' => ['/api/v1/organizations/{id}/bulk/import-users', ['file' => "email,name,password,role\nnew@example.com,New,Correct-Horse-1,User\n"], 201],
        ];
    }

    #[Test]
    #[DataProvider('sessionEndings')]
    public function an_ended_sso_session_leaves_the_count_at_once(string $ending): void
    {
        $url = "/api/v1/users/{$this->member->id}";
        $application = Application::factory()->create(['organization_id' => $this->owner->organization_id]);
        $session = SSOSession::factory()->create(['user_id' => $this->member->id, 'application_id' => $application->id]);
        $this->read($this->owner, $url)->assertJsonPath('data.sessions_count', 1);
        $this->assertRemembered($this->owner, $url);

        $ending === 'all' ? app(SsoSessionManager::class)->revokeUserSessions($this->member->id) : app(SsoSessionManager::class)->revokeSSOSession($session->session_token, $this->member->id);

        $this->read($this->owner, $url)->assertJsonPath('data.sessions_count', 0);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function sessionEndings(): array
    {
        return ['all sessions' => ['all'], 'one session' => ['one']];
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
    public function changed_and_reset_settings_show_at_once(): void
    {
        $url = "/api/v1/organizations/{$this->owner->organization_id}";
        $this->assertRemembered($this->owner, $url);

        $this->actingAsApiUserWithToken($this->owner->fresh())->putJson("{$url}/settings", ['session_timeout' => 900])->assertOk();
        $this->read($this->owner, $url)->assertHeader('X-Cache', 'MISS')->assertJsonPath('settings.session_timeout', 900);

        $this->actingAsApiUserWithToken($this->owner->fresh())->postJson("{$url}/settings/reset")->assertOk();
        $this->read($this->owner, $url)->assertHeader('X-Cache', 'MISS')->assertJsonPath('settings.session_timeout', 3600);
    }

    #[Test]
    public function a_created_a_moved_and_a_deleted_application_show_in_the_count(): void
    {
        $newOwner = $this->createApiOrganizationOwner();
        $count = fn (User $owner): int => $this->read($owner, '/api/v1/organizations')->assertOk()->json('data.0.applications_count');
        $this->assertSame([0, 0], [$count($this->owner), $count($newOwner)]);

        $application = Application::factory()->create(['organization_id' => $this->owner->organization_id]);
        $this->assertSame([1, 0], [$count($this->owner), $count($newOwner)]);

        $application->update(['organization_id' => $newOwner->organization_id]);
        $this->assertSame([0, 1], [$count($this->owner), $count($newOwner)]);

        $application->delete();
        $this->assertSame([0, 0], [$count($this->owner), $count($newOwner)]);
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
