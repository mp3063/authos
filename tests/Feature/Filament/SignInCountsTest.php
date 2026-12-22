<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\AuthenticationLogResource\Pages\ListAuthenticationLogs;
use App\Filament\Widgets\AuthStatsOverview;
use App\Filament\Widgets\LoginActivityChart;
use App\Filament\Widgets\OrganizationOverviewWidget;
use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\User;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use ReflectionMethod;
use Tests\Integration\IntegrationTestCase;

class SignInCountsTest extends IntegrationTestCase
{
    private User $admin;

    private User $member;

    protected function setUp(): void
    {
        parent::setUp();

        $this->admin = $this->createOrganizationAdmin(['email' => 'admin@example.com']);
        $this->member = User::factory()->create(['email' => 'member@example.com', 'password' => 'Correct-Horse-1', 'organization_id' => $this->admin->organization_id, 'mfa_methods' => null]);
    }

    #[Test]
    public function password_sign_ins_count_for_the_organization_of_the_user(): void
    {
        $this->postJson('/api/v1/auth/login', ['email' => 'member@example.com', 'password' => 'Correct-Horse-1'])->assertOk();
        $this->postJson('/api/v1/auth/login', ['email' => 'member@example.com', 'password' => 'wrong'])->assertUnauthorized();

        $this->assertSame([1, 1], $this->overviewOf($this->admin));
        $this->assertSame([0, 0], $this->overviewOf($this->createOrganizationAdmin()));
    }

    #[Test]
    public function the_sign_ins_of_a_moved_user_count_in_one_organization(): void
    {
        $newAdmin = $this->createOrganizationAdmin();
        $application = Application::factory()->create(['organization_id' => $this->admin->organization_id]);
        AuthenticationLog::factory()->create(['user_id' => $this->member->id, 'application_id' => $application->id, 'event' => 'sso_login_success', 'created_at' => now()]);

        $this->member->update(['organization_id' => $newAdmin->organization_id]);

        $this->assertSame([[0, 0], [1, 0]], [$this->overviewOf($this->admin), $this->overviewOf($newAdmin)]);
    }

    #[Test]
    #[DataProvider('events')]
    public function every_kind_of_sign_in_counts_everywhere(string $event, int $successful, int $failed): void
    {
        $log = AuthenticationLog::factory()->create(['user_id' => $this->member->id, 'application_id' => null, 'event' => $event, 'created_at' => now()]);

        $this->assertSame([$successful, $failed], $this->overviewOf($this->admin));

        $chart = $this->protectedResult(LoginActivityChart::class, 'getData')['datasets'];
        $this->assertSame([$successful, $failed], [array_sum($chart[0]['data']), array_sum($chart[1]['data'])]);

        foreach (['successful_logins' => $successful, 'failed_attempts' => $failed] as $tab => $expected) {
            Livewire::test(ListAuthenticationLogs::class)->set('activeTab', $tab)->{$expected ? 'assertCanSeeTableRecords' : 'assertCanNotSeeTableRecords'}([$log]);
        }

        $mfaTab = Livewire::test(ListAuthenticationLogs::class)->set('activeTab', 'mfa_events');
        $event === 'mfa_verification_failed' ? $mfaTab->assertCanSeeTableRecords([$log]) : $mfaTab->assertCanNotSeeTableRecords([$log]);

        $this->actingAs($this->createSuperAdmin());
        $this->assertSame([$successful, $failed], $this->figures(AuthStatsOverview::class));
    }

    /**
     * @return array<string, array{string, int, int}>
     */
    public static function events(): array
    {
        return [
            'password' => ['login_success', 1, 0],
            'social account' => ['social_login_success', 1, 0],
            'sso' => ['sso_login_success', 1, 0],
            'wrong password' => ['login_failed', 0, 1],
            'wrong mfa code' => ['mfa_verification_failed', 0, 1],
            'failed social account' => ['social_login_failed', 0, 1],
            'failed sso' => ['sso_login_failed', 0, 1],
            'no sign-in' => ['logout', 0, 0],
        ];
    }

    /**
     * @return array<int, int>
     */
    private function overviewOf(User $admin): array
    {
        $this->actingAs($admin);

        return $this->figures(OrganizationOverviewWidget::class);
    }

    /**
     * @return array<int, int>
     */
    private function figures(string $widget): array
    {
        $values = [];
        foreach ($this->protectedResult($widget, 'getStats') as $stat) {
            $values[$stat->getLabel()] = $stat->getValue();
        }

        return [$values['Today\'s Logins'], $values['Failed Attempts']];
    }

    /**
     * @return array<int|string, mixed>
     */
    private function protectedResult(string $widget, string $method): array
    {
        return new ReflectionMethod($widget, $method)->invoke(new $widget);
    }
}
