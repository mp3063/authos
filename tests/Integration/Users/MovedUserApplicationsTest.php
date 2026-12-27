<?php

namespace Tests\Integration\Users;

use App\Filament\Resources\AuthenticationLogResource\Pages\ListAuthenticationLogs;
use App\Filament\Resources\SecurityIncidentResource\Pages\ListSecurityIncidents;
use App\Filament\Resources\SecurityIncidentResource\Pages\ViewSecurityIncident;
use App\Filament\Resources\SSOSessionResource\Pages\ListSSOSessions;
use App\Filament\Widgets\ApplicationAccessMatrix;
use App\Filament\Widgets\RecentAuthenticationLogs;
use App\Filament\Widgets\UserActivityWidget;
use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\SecurityIncident;
use App\Models\SSOSession;
use App\Models\User;
use App\Services\SSO\SsoSessionManager;
use Laravel\Passport\Passport;
use Livewire\Livewire;
use Mockery\MockInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class MovedUserApplicationsTest extends IntegrationTestCase
{
    private User $owner;

    private User $previousOwner;

    private User $member;

    private Application $own;

    private Application $foreign;

    protected function setUp(): void
    {
        parent::setUp();

        $this->previousOwner = $this->createApiOrganizationOwner();
        $this->owner = $this->createApiOrganizationOwner();
        $this->member = User::factory()->create(['organization_id' => $this->previousOwner->organization_id]);
        $this->foreign = Application::factory()->create(['name' => 'Foreign shop', 'organization_id' => $this->previousOwner->organization_id]);
        $this->own = Application::factory()->create(['name' => 'Own shop', 'organization_id' => $this->owner->organization_id]);
        $this->member->applications()->attach([$this->foreign->id, $this->own->id], ['granted_at' => now(), 'login_count' => 1, 'last_login_at' => now()]);
    }

    #[Test]
    public function moving_removes_the_access_to_the_previous_organization_and_nothing_else(): void
    {
        foreach ([$this->foreign, $this->own] as $application) {
            SSOSession::factory()->create(['user_id' => $this->member->id, 'application_id' => $application->id]);
            Passport::token()->forceFill([
                'id' => 'token-'.$application->id, 'user_id' => $this->member->id, 'client_id' => $application->passport_client_id, 'scopes' => [], 'revoked' => false, 'expires_at' => now()->addHour(),
            ])->save();
        }

        $this->move($this->owner->organization_id);

        $this->assertSame([$this->own->id], $this->member->applications()->pluck('applications.id')->all());
        $this->assertSame([$this->own->id], $this->member->ssoSessions()->active()->pluck('application_id')->all());
        $this->assertDatabaseMissing('oauth_access_tokens', ['id' => 'token-'.$this->foreign->id]);
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => 'token-'.$this->own->id]);
    }

    #[Test]
    public function moving_revokes_tokens_of_a_foreign_application_the_user_never_had_a_grant_for(): void
    {
        $this->member->applications()->detach();
        foreach ([$this->foreign, $this->own] as $application) {
            Passport::token()->forceFill([
                'id' => 'token-'.$application->id, 'user_id' => $this->member->id, 'client_id' => $application->passport_client_id, 'scopes' => [], 'revoked' => false, 'expires_at' => now()->addHour(),
            ])->save();
            Passport::authCode()->forceFill([
                'id' => 'code-'.$application->id, 'user_id' => $this->member->id, 'client_id' => $application->passport_client_id, 'scopes' => '[]', 'revoked' => false, 'expires_at' => now()->addHour(),
            ])->save();
        }

        $this->move($this->owner->organization_id);

        $this->assertDatabaseMissing('oauth_access_tokens', ['id' => 'token-'.$this->foreign->id]);
        $this->assertDatabaseMissing('oauth_auth_codes', ['id' => 'code-'.$this->foreign->id]);
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => 'token-'.$this->own->id]);
        $this->assertDatabaseHas('oauth_auth_codes', ['id' => 'code-'.$this->own->id]);
    }

    #[Test]
    public function the_activity_widget_does_not_show_the_previous_organization_who_the_user_is_now(): void
    {
        $log = AuthenticationLog::factory()->create(['user_id' => $this->member->id, 'application_id' => $this->foreign->id, 'event' => 'sso_login_success']);
        $this->move($this->owner->organization_id);
        $this->member->update(['name' => 'Name after the move', 'email' => 'after@example.com']);
        $this->actingAs($this->previousOwner);

        Livewire::test(UserActivityWidget::class)
            ->assertCanSeeTableRecords([$log])
            ->assertSee('Former member')
            ->assertDontSee('Name after the move')
            ->assertDontSee('after@example.com')
            ->mountTableAction('view_details', $log)
            ->assertMountedActionModalSee('Former member')
            ->assertMountedActionModalDontSee(['Name after the move', 'after@example.com', $this->owner->organization->name]);
    }

    #[Test]
    public function searching_and_sorting_the_logs_does_not_reveal_foreign_application_names(): void
    {
        $this->foreign->update(['name' => 'AAA foreign']);
        $middle = Application::factory()->create(['name' => 'MMM shop', 'organization_id' => $this->owner->organization_id]);
        [$foreignLog, $ownLog, $middleLog] = array_map(
            fn (Application $application) => AuthenticationLog::factory()->create(['user_id' => $this->member->id, 'application_id' => $application->id, 'event' => 'sso_login_success']),
            [$this->foreign, $this->own, $middle],
        );
        $this->move($this->owner->organization_id);
        $this->actingAs($this->owner);

        Livewire::test(ListAuthenticationLogs::class)->searchTable('AAA foreign')->assertCanNotSeeTableRecords([$foreignLog]);
        Livewire::test(ListAuthenticationLogs::class)->searchTable('Own shop')->assertCanSeeTableRecords([$ownLog]);
        foreach ([ListAuthenticationLogs::class, ListSSOSessions::class] as $page) {
            $column = Livewire::test($page)->sortTable('application.name');
            $sql = $column->instance()->getFilteredSortedTableQuery()->toRawSql();
            $this->assertStringContainsString('"applications"."organization_id" = '.$this->owner->organization_id, substr($sql, (int) strpos($sql, 'order by')));
        }
        Livewire::test(ListAuthenticationLogs::class)->sortTable('application.name')->assertCanSeeTableRecords([$middleLog, $ownLog], inOrder: true);
    }

    #[Test]
    public function leaving_every_organization_removes_all_access(): void
    {
        SSOSession::factory()->create(['user_id' => $this->member->id, 'application_id' => $this->foreign->id]);

        $this->move(null);

        $this->assertSame(0, $this->member->applications()->count());
        $this->assertSame(0, $this->member->ssoSessions()->active()->count());
    }

    #[Test]
    public function a_move_whose_cleanup_fails_does_not_happen(): void
    {
        $this->mock(SsoSessionManager::class, fn (MockInterface $mock) => $mock->shouldReceive('revokeUserSessions')->andThrow(new RuntimeException('down')));
        SSOSession::factory()->create(['user_id' => $this->member->id, 'application_id' => $this->foreign->id]);
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        $this->putJson("/api/v1/users/{$this->member->id}", ['organization_id' => $this->owner->organization_id])->assertServerError();

        $this->assertSame($this->previousOwner->organization_id, $this->member->fresh()->organization_id);
        $this->assertSame(2, $this->member->applications()->count());
    }

    #[Test]
    public function the_access_matrix_drops_a_moved_user_at_once(): void
    {
        $this->actingAs($this->previousOwner);
        $names = fn (): array => Livewire::test(ApplicationAccessMatrix::class)->instance()->getViewData()['users']->pluck('name')->all();
        $this->assertContains($this->member->name, $names());

        $this->move($this->owner->organization_id);

        $this->assertNotContains($this->member->name, $names());
    }

    #[Test]
    #[TestWith([false])]
    #[TestWith([true])]
    public function security_incidents_do_not_show_the_previous_organization_who_the_user_is_now(bool $deleted): void
    {
        $incident = SecurityIncident::factory()->create(['user_id' => $this->member->id, 'organization_id' => $this->previousOwner->organization_id]);
        $this->move($this->owner->organization_id);
        $this->member->update(['name' => 'Name after the move', 'email' => 'after@example.com']);
        if ($deleted) {
            $this->member->delete();
        }
        $this->actingAs($this->previousOwner);

        foreach ([Livewire::test(ListSecurityIncidents::class), Livewire::test(ViewSecurityIncident::class, ['record' => $incident->getRouteKey()])] as $page) {
            $page->assertSee('Former member')->assertDontSee('Name after the move')->assertDontSee('after@example.com');
            $page->refresh()->assertSee('Former member')->assertDontSee('Name after the move')->assertDontSee('after@example.com');
        }
        Livewire::test(ListSecurityIncidents::class)->searchTable('Name after the move')->assertCanNotSeeTableRecords([$incident]);
    }

    #[Test]
    public function another_change_keeps_the_access(): void
    {
        $this->member->update(['name' => 'Renamed']);

        $this->assertSame(2, $this->member->applications()->count());
    }

    #[Test]
    public function the_previous_organization_no_longer_sees_the_user(): void
    {
        $this->actingAsApiUserWithToken($this->previousOwner);
        $id = $this->previousOwner->organization_id;
        $urls = ["/api/v1/applications/{$this->foreign->id}/users", "/api/v1/organizations/{$id}/reports/user-activity"];
        foreach ($urls as $url) {
            $this->assertStringContainsString($this->member->email, (string) $this->getJson($url)->assertOk()->getContent(), $url);
        }

        $this->move($this->owner->organization_id);

        foreach ($urls as $url) {
            $this->assertStringNotContainsString($this->member->email, (string) $this->getJson($url)->assertOk()->getContent(), $url);
        }
    }

    #[Test]
    public function an_owner_sees_only_the_applications_of_their_organization(): void
    {
        $this->moveAndKeepAccess();
        $this->actingAsApiUserWithToken($this->owner);

        $this->assertSame([$this->own->id], $this->applicationIds());
        $user = $this->getJson("/api/v1/users/{$this->member->id}")->assertOk();
        $this->assertSame([$this->own->id], $user->json('data.applications.*.id'));
        $user->assertJsonPath('data.applications_count', 1);
    }

    #[Test]
    public function a_super_admin_sees_all_applications(): void
    {
        $this->moveAndKeepAccess();
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        $this->assertEqualsCanonicalizing([$this->own->id, $this->foreign->id], $this->applicationIds());
        $this->assertEqualsCanonicalizing(
            [$this->own->id, $this->foreign->id],
            $this->getJson("/api/v1/users/{$this->member->id}")->assertOk()->json('data.applications.*.id'),
        );
    }

    /**
     * @param  class-string  $component
     */
    #[Test]
    #[DataProvider('histories')]
    public function the_history_of_a_moved_user_does_not_name_foreign_applications(string $component): void
    {
        foreach ([$this->foreign, $this->own] as $application) {
            AuthenticationLog::factory()->create(['user_id' => $this->member->id, 'application_id' => $application->id, 'event' => 'sso_login_success']);
            SSOSession::factory()->create(['user_id' => $this->member->id, 'application_id' => $application->id]);
        }
        $this->move($this->owner->organization_id);

        $this->actingAs($this->owner);
        Livewire::test($component)->assertSee('Own shop')->assertDontSee('Foreign shop');

        $this->actingAs($this->createSuperAdmin());
        Livewire::test($component)->assertSee('Foreign shop');
    }

    /**
     * @return array<string, array{class-string}>
     */
    public static function histories(): array
    {
        return [
            'authentication logs' => [ListAuthenticationLogs::class],
            'sso sessions' => [ListSSOSessions::class],
            'recent logs widget' => [RecentAuthenticationLogs::class],
            'user activity widget' => [UserActivityWidget::class],
        ];
    }

    private function move(?int $organizationId): void
    {
        $this->member->update(['organization_id' => $organizationId]);
    }

    private function moveAndKeepAccess(): void
    {
        $this->move($this->owner->organization_id);
        $this->member->applications()->syncWithoutDetaching([$this->foreign->id => ['granted_at' => now()]]);
    }

    /**
     * @return array<int, int>
     */
    private function applicationIds(): array
    {
        return $this->getJson("/api/v1/users/{$this->member->id}/applications")->assertOk()->json('data.*.id');
    }
}
