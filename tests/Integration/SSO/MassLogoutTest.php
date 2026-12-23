<?php

namespace Tests\Integration\SSO;

use App\Models\Organization;
use App\Models\SSOSession;
use App\Models\User;
use App\Services\Auth\MfaEnforcementRevoker;
use App\Services\CacheInvalidationService;
use App\Services\SSO\SsoSessionEnder;
use App\Services\SSO\SsoSessionManager;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\Models\Role;
use Tests\Integration\IntegrationTestCase;

class MassLogoutTest extends IntegrationTestCase
{
    #[Test]
    public function signing_out_an_organization_takes_the_same_number_of_queries_for_any_number_of_sessions(): void
    {
        $this->assertSame($this->queriesToSignOut(sessions: 2), $this->queriesToSignOut(sessions: 8));
    }

    #[Test]
    public function signing_out_an_organization_spares_only_real_super_admins(): void
    {
        $organization = Organization::factory()->create();
        $superAdmin = $this->createSuperAdmin(['organization_id' => $organization->id]);
        [$namesake, $deleted] = User::factory()->count(2)->create(['organization_id' => $organization->id])->all();
        $role = (new Role)->forceFill(['name' => 'Super Admin', 'guard_name' => 'web', 'organization_id' => $organization->id]);
        $role->save();
        $namesake->roles()->attach($role->id, ['organization_id' => $organization->id]);
        $deleted->delete();
        foreach ([$superAdmin, $namesake, $deleted] as $user) {
            SSOSession::factory()->create(['user_id' => $user->id]);
        }

        app(MfaEnforcementRevoker::class)->revokeAllForOrganizationMembers($organization);

        $this->assertSame([$superAdmin->id], SSOSession::query()->whereNull('logged_out_at')->pluck('user_id')->all());
    }

    #[Test]
    public function signing_out_a_user_takes_the_same_number_of_queries_for_any_number_of_sessions(): void
    {
        $queries = function (int $sessions): int {
            $user = User::factory()->create();
            SSOSession::factory()->count($sessions)->create(['user_id' => $user->id]);

            return $this->countQueries(fn () => $this->assertSame($sessions, app(SsoSessionManager::class)->revokeUserSessions($user->id)));
        };

        $this->assertSame($queries(1), $queries(5));
    }

    #[Test]
    public function ending_sessions_drops_the_cached_answers_of_their_organizations_only(): void
    {
        [$first, $second, $other] = User::factory()->count(3)->sequence(fn (): array => ['organization_id' => Organization::factory()])->create()->all();
        foreach ([$first, $second, $other] as $user) {
            SSOSession::factory()->create(['user_id' => $user->id]);
        }
        $caches = app(CacheInvalidationService::class);
        $versions = fn (): array => array_map($caches->versionFor(...), [$first, $second, $other]);
        $before = $versions();

        $ended = app(SsoSessionEnder::class)->end(SSOSession::query()->whereIn('user_id', [$first->id, $second->id]));

        $after = $versions();
        $this->assertSame(2, $ended);
        $this->assertNotSame($before[0], $after[0]);
        $this->assertNotSame($before[1], $after[1]);
        $this->assertSame($before[2], $after[2]);
        $this->assertSame([$other->id], SSOSession::query()->whereNull('logged_out_at')->pluck('user_id')->all());
    }

    #[Test]
    public function a_mass_logout_with_nothing_to_end_keeps_the_cached_answers(): void
    {
        $user = User::factory()->create();
        $caches = app(CacheInvalidationService::class);
        $before = $caches->versionFor($user);

        $this->assertSame(0, app(SsoSessionEnder::class)->end(SSOSession::query()->where('user_id', $user->id)));

        $this->assertSame($before, $caches->versionFor($user));
    }

    private function queriesToSignOut(int $sessions): int
    {
        $organization = Organization::factory()->create();
        User::factory()->count($sessions)->create(['organization_id' => $organization->id])
            ->each(fn (User $user) => SSOSession::factory()->create(['user_id' => $user->id]));

        return $this->countQueries(fn () => $this->assertSame($sessions, app(MfaEnforcementRevoker::class)->revokeAllForOrganizationMembers($organization)['sso']));
    }

    private function countQueries(callable $action): int
    {
        DB::flushQueryLog();
        DB::enableQueryLog();
        $action();
        $log = DB::getQueryLog();
        DB::disableQueryLog();

        return count(array_filter($log, fn (array $entry): bool => str_contains($entry['query'], 'sso_sessions') || str_contains($entry['query'], 'select "organization_id"') || str_contains($entry['query'], 'model_has_roles')));
    }
}
