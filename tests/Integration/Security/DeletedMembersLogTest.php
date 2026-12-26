<?php

namespace Tests\Integration\Security;

use App\Filament\Resources\AccountLockoutResource\Pages\ListAccountLockouts;
use App\Filament\Resources\AccountLockoutResource\Pages\ViewAccountLockout;
use App\Filament\Resources\AuthenticationLogResource\Pages\ListAuthenticationLogs;
use App\Filament\Resources\SecurityIncidentResource\Pages\ListSecurityIncidents;
use App\Filament\Resources\SecurityIncidentResource\Pages\ViewSecurityIncident;
use App\Models\AccountLockout;
use App\Models\AuditExport;
use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\SecurityIncident;
use App\Models\User;
use App\Services\AuditExportService;
use App\Services\ComplianceReportService;
use App\Services\OrganizationReportingService;
use App\Services\Security\AccountLockoutService;
use Illuminate\Support\Arr;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Storage;
use Livewire\Livewire;
use PhpOffice\PhpSpreadsheet\IOFactory;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class DeletedMembersLogTest extends IntegrationTestCase
{
    private Organization $organization;

    private User $owner;

    private User $member;

    private AuthenticationLog $failure;

    protected function setUp(): void
    {
        parent::setUp();

        $this->owner = $this->createApiOrganizationOwner();
        $this->organization = $this->owner->organization;
        $this->member = User::factory()->create(['organization_id' => $this->organization->id, 'name' => 'Gone Member']);
        AuthenticationLog::query()->delete();
        AuthenticationLog::factory()->create(['user_id' => $this->member->id, 'event' => 'login_success', 'success' => true, 'created_at' => now()->subHour()]);
        $this->failure = AuthenticationLog::factory()->create(['user_id' => $this->member->id, 'event' => 'login_failed', 'success' => false, 'created_at' => now()->subHour()]);
        $foreign = User::factory()->create(['organization_id' => Organization::factory()->create()->id]);
        AuthenticationLog::factory()->create(['user_id' => $foreign->id, 'event' => 'login_failed', 'success' => false, 'created_at' => now()->subHour()]);
        $foreign->delete();

        $this->actingAsApiUserWithToken($this->owner)->deleteJson("/api/v1/users/{$this->member->id}")->assertNoContent();
    }

    #[Test]
    #[TestWith(['json'])]
    #[TestWith(['csv'])]
    public function the_audit_export_shows_who_was_deleted(string $format): void
    {
        Storage::fake('local');
        Queue::fake();
        $this->actingAsApiUserWithToken($this->owner, ['enterprise.audit.manage'])
            ->postJson('/api/v1/enterprise/audit/export', ['format' => $format, 'start_date' => now()->subDay()->toDateString(), 'end_date' => now()->toDateString()])
            ->assertCreated();
        $export = AuditExport::sole();

        app(AuditExportService::class)->processExport($export);

        $entries = $this->entriesIn($export->fresh()->file_path, $format);
        $this->assertEqualsCanonicalizing(['login_success', 'login_failed', 'user_deleted_by_admin'], $entries->pluck('event')->all());
        $this->assertSame([['Gone Member', $this->member->email]], $entries->map(fn (array $entry): array => [$entry['user_name'], $entry['user_email']])->unique()->values()->all());
        $this->assertArrayNotHasKey('user', $entries->first());
    }

    /**
     * @return Collection<int, array<string, mixed>>
     */
    private function entriesIn(string $file, string $format): Collection
    {
        if ($format === 'json') {
            return collect(Storage::disk('local')->json($file));
        }

        $rows = IOFactory::load(Storage::disk('local')->path($file))->getActiveSheet()->toArray(calculateFormulas: false);
        $header = array_shift($rows);

        return collect($rows)->map(fn (array $row): array => array_combine($header, $row));
    }

    #[Test]
    public function the_analytics_and_the_reports_count_the_sign_ins_of_deleted_members(): void
    {
        $reports = app(OrganizationReportingService::class);

        $activity = $reports->generateUserActivityReport($this->organization->id)['login_statistics'];
        $event = $reports->generateSecurityAuditReport($this->organization->id)['recent_security_events']->sole();

        $this->assertEquals([1, 1], [$activity['total_logins'], $activity['failed_logins']]);
        $this->assertSame('Gone Member', $event['user']['name']);
        $this->getJson("/api/v1/organizations/{$this->organization->id}/analytics")->assertOk()
            ->assertJsonPath('data.successful_logins', 1)
            ->assertJsonPath('data.failed_logins', 1)
            ->assertJsonCount(1, 'data.login_trends');
    }

    #[Test]
    public function the_compliance_report_counts_the_entries_of_deleted_members(): void
    {
        $service = app(ComplianceReportService::class);
        $report = $service->generateSOC2Report($this->organization);

        $this->assertSame([2, 1, 1], [$report['authentication']['total_attempts'], $report['authentication']['successful_logins'], $report['authentication']['failed_logins']]);
        $this->assertSame(1, $report['security_incidents']['failed_login_attempts']);
        $this->assertSame([3, 3], array_values(Arr::only($service->generateISO27001Report($this->organization)['audit_trail'], ['total_audit_records', 'records_in_period'])));
        $this->assertSame(3, $service->generateGDPRReport($this->organization)['data_access_logs']['total_access_logs']);
    }

    #[Test]
    public function incidents_and_lockouts_of_deleted_members_show_the_name_and_no_link(): void
    {
        $incident = SecurityIncident::factory()->create(['user_id' => $this->member->id, 'organization_id' => $this->organization->id]);
        $lockout = AccountLockout::factory()->active()->create(['user_id' => $this->member->id]);
        $foreign = User::factory()->create(['organization_id' => Organization::factory()->create()->id]);
        $foreignLockout = AccountLockout::factory()->active()->create(['user_id' => $foreign->id]);
        $foreign->delete();
        $this->actingAs($this->owner->fresh(), 'web');
        $link = route('filament.admin.resources.users.view', $this->member);

        Livewire::test(ListSecurityIncidents::class)->assertCanSeeTableRecords([$incident])->assertSee('Gone Member');
        Livewire::test(ViewSecurityIncident::class, ['record' => $incident->getRouteKey()])->assertSee('Gone Member');
        Livewire::test(ListAccountLockouts::class)->assertCanSeeTableRecords([$lockout])->assertCanNotSeeTableRecords([$foreignLockout])->assertSee('Gone Member')->assertDontSee($link);
        Livewire::test(ViewAccountLockout::class, ['record' => $lockout->getRouteKey()])->assertSee('Gone Member')->assertDontSee($link);
        $this->assertFalse($this->owner->can('view', $foreignLockout->fresh()));
        $this->assertFalse($this->owner->can('update', $foreignLockout->fresh()));
    }

    #[Test]
    public function a_deleted_member_gets_no_mail_when_a_lockout_ends(): void
    {
        Notification::fake();
        AccountLockout::factory()->active()->create(['user_id' => $this->member->id, 'email' => $this->member->email]);
        $service = app(AccountLockoutService::class);

        $this->assertTrue($service->unlockAccount($this->member->email, 'admin'));
        AccountLockout::factory()->create(['user_id' => $this->member->id, 'email' => $this->member->email, 'unlocked_at' => null, 'unlock_at' => now()->subMinute()]);
        $service->unlockExpiredAccounts();

        $this->assertSame(0, AccountLockout::whereNull('unlocked_at')->count());
        Notification::assertNothingSent();
    }

    #[Test]
    public function the_log_screen_shows_deleted_members_by_name_and_without_a_link(): void
    {
        $this->actingAs($this->owner->fresh(), 'web');

        Livewire::test(ListAuthenticationLogs::class)
            ->assertCountTableRecords(3)
            ->assertSee('Gone Member')
            ->assertDontSee(route('filament.admin.resources.users.view', $this->member));
        $this->get(route('filament.admin.resources.authentication-logs.view', $this->failure))->assertOk()->assertSee('Gone Member');
    }
}
