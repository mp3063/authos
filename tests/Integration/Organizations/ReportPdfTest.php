<?php

namespace Tests\Integration\Organizations;

use App\Models\AccountLockout;
use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\IpBlocklist;
use App\Models\SecurityIncident;
use App\Models\User;
use App\Services\OrganizationReportingService;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Storage;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ReportPdfTest extends IntegrationTestCase
{
    private User $owner;

    private string $root;

    protected function setUp(): void
    {
        parent::setUp();

        $this->root = sys_get_temp_dir().'/authos-reports-'.uniqid();
        config(['filesystems.disks.local.root' => $this->root]);
        Storage::forgetDisk('local');
        $this->owner = $this->createApiOrganizationOwner();
        $this->actingAsApiUserWithToken($this->owner);
    }

    protected function tearDown(): void
    {
        File::deleteDirectory($this->root);

        parent::tearDown();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function reports(): array
    {
        return ['user activity' => ['user-activity'], 'application usage' => ['application-usage'], 'security audit' => ['security-audit']];
    }

    #[Test]
    #[DataProvider('reports')]
    public function a_pdf_report_can_be_downloaded_with_its_link_until_it_expires(string $report): void
    {
        $this->addActivity();

        $url = $this->getJson("/api/v1/organizations/{$this->owner->organization_id}/reports/{$report}?format=pdf")->assertOk()->json('data.download_url');

        $this->assertStringStartsWith('%PDF', (string) $this->get($url)->assertOk()->streamedContent());
        $this->get(strtok($url, '?'))->assertForbidden();
        $this->travel(25)->hours();
        $this->get($url)->assertForbidden();
    }

    #[Test]
    #[DataProvider('reports')]
    public function an_organization_without_activity_gets_a_pdf_too(string $report): void
    {
        $this->getJson("/api/v1/organizations/{$this->owner->organization_id}/reports/{$report}?format=pdf")->assertOk();
    }

    #[Test]
    public function an_exported_user_list_can_be_downloaded_with_its_link(): void
    {
        $url = $this->postJson("/api/v1/organizations/{$this->owner->organization_id}/bulk/export-users", ['format' => 'csv'])->assertOk()->json('data.download_url');

        $this->assertStringContainsString($this->owner->email, (string) $this->get($url)->assertOk()->streamedContent());
        $this->get(strtok($url, '?'))->assertForbidden();
    }

    #[Test]
    public function names_are_escaped_in_the_pdf(): void
    {
        $this->addActivity();
        $reports = app(OrganizationReportingService::class);
        $data = [
            'user_activity' => $reports->generateUserActivityReport($this->owner->organization_id),
            'application_usage' => $reports->generateApplicationUsageReport($this->owner->organization_id),
            'security_audit' => $reports->generateSecurityAuditReport($this->owner->organization_id),
        ];

        foreach ($data as $view => $report) {
            $html = view("reports.{$view}", ['report' => $report, 'branding' => null])->render();
            $this->assertStringContainsString('&lt;img src=x&gt;', $html, $view);
            $this->assertStringNotContainsString('<img src=x>', $html, $view);
        }
    }

    #[Test]
    public function the_security_audit_shows_the_incidents_of_the_organization(): void
    {
        $member = User::factory()->create(['organization_id' => $this->owner->organization_id]);
        $stranger = User::factory()->create();
        $incident = ['organization_id' => $this->owner->organization_id, 'detected_at' => now()->subDay(), 'severity' => 'low', 'status' => 'open', 'type' => 'brute_force'];
        SecurityIncident::factory()->create([...$incident, 'severity' => 'critical']);
        SecurityIncident::factory()->create([...$incident, 'status' => 'resolved']);
        SecurityIncident::factory()->create([...$incident, 'detected_at' => now()->subDays(91)]);
        SecurityIncident::factory()->create([...$incident, 'organization_id' => $stranger->organization_id]);
        foreach ([[$member, '203.0.113.1'], [$stranger, '203.0.113.2']] as [$user, $ipAddress]) {
            AuthenticationLog::factory()->create(['user_id' => $user->id, 'event' => 'login_failed', 'success' => false, 'ip_address' => $ipAddress, 'created_at' => now()->subHour()]);
            IpBlocklist::factory()->create(['ip_address' => $ipAddress, 'is_active' => true, 'expires_at' => null]);
            AccountLockout::factory()->create(['user_id' => $user->id, 'email' => $user->email, 'unlock_at' => now()->addHour(), 'unlocked_at' => null]);
        }
        AccountLockout::factory()->create(['user_id' => $member->id, 'email' => $member->email, 'unlock_at' => now()->subHour(), 'unlocked_at' => null]);

        $this->getJson("/api/v1/organizations/{$this->owner->organization_id}/reports/security-audit")->assertOk()
            ->assertJsonPath('data.summary', [
                'total_incidents' => 2, 'critical_incidents' => 1, 'resolved_incidents' => 1, 'failed_logins' => 1, 'blocked_ips' => 1, 'locked_accounts' => 1,
            ])
            ->assertJsonPath('data.incidents_by_type', ['brute_force' => 2])
            ->assertJsonPath('data.incidents_by_severity', ['critical' => 1, 'low' => 1]);
    }

    private function addActivity(): void
    {
        $member = User::factory()->create(['organization_id' => $this->owner->organization_id, 'name' => '<img src=x>', 'mfa_methods' => null]);
        $application = Application::factory()->create(['organization_id' => $this->owner->organization_id, 'name' => '<img src=x>']);
        $member->applications()->attach($application, ['granted_at' => now(), 'last_login_at' => now(), 'login_count' => 3]);
        AuthenticationLog::factory()->create(['user_id' => $member->id, 'event' => 'login_success', 'success' => true, 'created_at' => now()->subHour()]);
        AuthenticationLog::factory()->count(10)->create(['user_id' => $member->id, 'event' => 'login_failed', 'success' => false, 'ip_address' => '203.0.113.9', 'created_at' => now()->subHour()]);
    }
}
