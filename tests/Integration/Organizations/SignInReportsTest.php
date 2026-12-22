<?php

namespace Tests\Integration\Organizations;

use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\User;
use App\Services\ComplianceReportService;
use App\Services\OrganizationReportingService;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class SignInReportsTest extends IntegrationTestCase
{
    private User $owner;

    private User $member;

    protected function setUp(): void
    {
        parent::setUp();

        $this->owner = $this->createApiOrganizationOwner();
        $this->member = User::factory()->create(['organization_id' => $this->owner->organization_id]);
        $application = Application::factory()->create(['organization_id' => $this->owner->organization_id]);
        $this->member->applications()->attach($application, ['granted_at' => now()]);

        $events = ['login_success' => true, 'social_login_success' => true, 'sso_login_success' => true, 'login_failed' => false, 'mfa_verification_failed' => false, 'logout' => true, 'token_created' => true, 'suspicious_activity' => false];
        foreach ($events as $event => $success) {
            AuthenticationLog::factory()->create([
                'user_id' => $this->member->id, 'application_id' => $application->id, 'event' => $event, 'success' => $success, 'created_at' => now()->subHour(),
            ]);
        }
        $this->actingAsApiUserWithToken($this->owner);
    }

    #[Test]
    public function the_organization_analytics_count_every_kind_of_sign_in(): void
    {
        $organization = "/api/v1/organizations/{$this->owner->organization_id}";

        $this->getJson("{$organization}/analytics")->assertOk()
            ->assertJsonPath('data.successful_logins', 3)
            ->assertJsonPath('data.failed_logins', 2)
            ->assertJsonPath('data.unique_users_logged_in', 1);
    }

    #[Test]
    public function the_organization_reports_count_every_kind_of_sign_in(): void
    {
        $reports = app(OrganizationReportingService::class);
        $url = "/api/v1/organizations/{$this->owner->organization_id}/reports";

        $activity = $reports->generateUserActivityReport($this->owner->organization_id)['login_statistics'];
        $audit = $reports->generateSecurityAuditReport($this->owner->organization_id);

        $this->assertEquals([3, 2, 2], [$activity['total_logins'], $activity['failed_logins'], $audit['security_summary']['total_failed_logins']]);
        $this->assertEqualsCanonicalizing(['login_failed', 'mfa_verification_failed'], $audit['recent_security_events']->pluck('event')->all());
        $this->getJson("{$url}/user-activity")->assertOk()->assertJsonPath('data.summary.total_logins', 3);
        $this->getJson("{$url}/security-audit")->assertOk()->assertJsonPath('data.summary.failed_logins', 2);
    }

    #[Test]
    public function the_compliance_report_counts_sign_ins_and_nothing_else(): void
    {
        $report = app(ComplianceReportService::class)->generateSOC2Report($this->owner->organization);

        $this->assertSame([5, 3, 2], [$report['authentication']['total_attempts'], $report['authentication']['successful_logins'], $report['authentication']['failed_logins']]);
        $this->assertSame(2, $report['security_incidents']['failed_login_attempts']);
    }

    #[Test]
    public function the_application_analytics_and_the_profile_count_every_kind_of_sign_in(): void
    {
        $application = $this->member->applications()->sole();
        $refreshing = User::factory()->create(['organization_id' => $this->owner->organization_id]);
        AuthenticationLog::factory()->create(['user_id' => $refreshing->id, 'application_id' => $application->id, 'event' => 'token_refresh', 'created_at' => now()->subHour()]);
        AuthenticationLog::factory()->create(['user_id' => $this->owner->id, 'application_id' => $application->id, 'event' => 'sso_identity_mismatch', 'success' => false, 'created_at' => now()->subHour()]);

        $this->getJson("/api/v1/applications/{$application->id}/analytics")->assertOk()
            ->assertJsonPath('data.successful_logins', 3)
            ->assertJsonPath('data.failed_logins', 3)
            ->assertJsonPath('data.unique_active_users', 2);

        $this->actingAsApiUserWithToken($this->member)->getJson('/api/v1/profile/security')->assertOk()->assertJsonCount(3, 'data.recent_logins');
    }
}
