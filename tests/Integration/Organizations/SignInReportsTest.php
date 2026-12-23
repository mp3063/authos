<?php

namespace Tests\Integration\Organizations;

use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\Organization;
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

    #[Test]
    public function the_reports_count_the_members_of_the_organization_with_or_without_an_application(): void
    {
        $organizationId = $this->owner->organization_id;
        $withoutApplication = User::factory()->create(['organization_id' => $organizationId, 'mfa_methods' => []]);
        $outsider = User::factory()->create(['organization_id' => Organization::factory()->create()->id]);
        $outsider->applications()->attach($this->member->applications()->sole(), ['granted_at' => now(), 'last_login_at' => now(), 'login_count' => 9]);
        foreach ([$withoutApplication, $outsider] as $user) {
            AuthenticationLog::factory()->count(2)->create(['user_id' => $user->id, 'event' => 'login_success', 'success' => true, 'created_at' => now()->subHour()]);
            AuthenticationLog::factory()->create(['user_id' => $user->id, 'event' => 'login_failed', 'success' => false, 'created_at' => now()->subHour()]);
        }
        $reports = app(OrganizationReportingService::class);

        $activity = $reports->generateUserActivityReport($organizationId);
        $audit = $reports->generateSecurityAuditReport($organizationId);

        $this->assertSame([3, 2, 3], [$activity['user_statistics']['total_users'], $activity['user_statistics']['active_users'], $activity['user_statistics']['new_users']]);
        $this->assertEquals([5, 3, 2], [$activity['login_statistics']['total_logins'], $activity['login_statistics']['failed_logins'], $activity['login_statistics']['unique_active_users']]);
        $this->assertEquals(3, $audit['security_summary']['total_failed_logins']);
        $this->assertContains($withoutApplication->id, $audit['users_without_mfa']->pluck('id'));
        $this->assertSame([[$this->owner->id, ['Organization Owner']]], $audit['privileged_users']->map(fn (array $user): array => [$user['id'], $user['roles']->all()])->all());
        $this->assertContains(['role' => 'Organization Owner', 'count' => 1], $activity['role_distribution']);
        $this->assertNotContains($outsider->id, [...$activity['top_users']->pluck('id'), ...$audit['users_without_mfa']->pluck('id')]);
        $this->getJson("/api/v1/organizations/{$organizationId}/reports/user-activity")->assertOk()
            ->assertJsonPath('data.summary.total_users', 3)
            ->assertJsonPath('data.summary.active_users', 2);
    }

    #[Test]
    public function a_member_with_an_empty_list_of_mfa_methods_does_not_count_as_using_mfa(): void
    {
        User::query()->where('organization_id', $this->owner->organization_id)->update(['mfa_methods' => null]);
        $this->member->forceFill(['mfa_methods' => []])->save();
        User::factory()->create(['organization_id' => $this->owner->organization_id, 'mfa_methods' => ['totp']])
            ->applications()->attach($this->member->applications()->sole(), ['granted_at' => now()]);

        $statistics = app(OrganizationReportingService::class)->generateUserActivityReport($this->owner->organization_id)['user_statistics'];

        $this->assertSame(1, $statistics['mfa_enabled_users']);
    }

    #[Test]
    public function the_reports_of_an_organization_without_members_are_empty(): void
    {
        $organization = Organization::factory()->create();
        $reports = app(OrganizationReportingService::class);

        $this->assertSame(0, $reports->generateUserActivityReport($organization->id)['user_statistics']['total_users']);
        $this->assertSame(0, $reports->generateSecurityAuditReport($organization->id)['security_summary']['users_without_mfa']);
    }
}
