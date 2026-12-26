<?php

namespace Tests\Integration\Security;

use App\Filament\Resources\ApplicationResource\Pages\ListApplications;
use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\Invitation;
use App\Models\Organization;
use App\Models\User;
use Filament\Actions\DeleteAction;
use Filament\Actions\DeleteBulkAction;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class DeletesKeepTheAuditTrailTest extends IntegrationTestCase
{
    private const string PASSWORD = 'Str0ng!Passw0rd#2026';

    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create();
    }

    #[Test]
    public function an_application_with_log_entries_can_be_deleted_through_the_api(): void
    {
        [$application, $log] = $this->applicationWithLog();

        $this->actingAsApiUserWithToken($this->createUser(['organization_id' => $this->organization->id], 'Organization Owner'))
            ->deleteJson("/api/v1/applications/{$application->id}")
            ->assertNoContent();

        $this->assertApplicationGoneAndLogKept($application, $log);
    }

    #[Test]
    public function applications_with_log_entries_can_be_deleted_in_the_panel(): void
    {
        [$single, $singleLog] = $this->applicationWithLog();
        [$bulk, $bulkLog] = $this->applicationWithLog();
        $this->actingAs($this->createSuperAdmin());

        Livewire::test(ListApplications::class)
            ->callTableAction(DeleteAction::class, $single)
            ->callTableBulkAction(DeleteBulkAction::class, [$bulk]);

        $this->assertApplicationGoneAndLogKept($single, $singleLog);
        $this->assertApplicationGoneAndLogKept($bulk, $bulkLog);
    }

    #[Test]
    public function an_organization_whose_application_has_log_entries_can_be_deleted_for_good(): void
    {
        [$application, $log] = $this->applicationWithLog();

        $this->organization->forceDelete();

        $this->assertDatabaseMissing('organizations', ['id' => $this->organization->id]);
        $this->assertApplicationGoneAndLogKept($application, $log);
    }

    #[Test]
    public function the_log_entries_of_a_deleted_user_stay_with_the_deletion_itself(): void
    {
        $member = $this->memberWhoSignedIn();
        $logs = AuthenticationLog::where('user_id', $member->id)->pluck('id');
        $this->assertNotEmpty($logs);

        $this->deleteThroughTheApi($member);

        $this->assertSoftDeleted($member);
        $this->assertSame($logs->count(), AuthenticationLog::whereKey($logs)->where('user_id', $member->id)->count());
        $this->assertDatabaseHas('authentication_logs', ['user_id' => $member->id, 'event' => 'user_deleted_by_admin', 'success' => true]);
    }

    #[Test]
    public function a_user_who_sent_invitations_can_be_deleted_and_the_invitations_stay(): void
    {
        $member = User::factory()->create(['organization_id' => $this->organization->id]);
        $invitation = Invitation::factory()->create(['organization_id' => $this->organization->id, 'inviter_id' => $member->id]);

        $this->deleteThroughTheApi($member);

        $this->assertSoftDeleted($member);
        $this->assertDatabaseHas('invitations', ['id' => $invitation->id, 'inviter_id' => $member->id]);
    }

    /**
     * @return array{Application, AuthenticationLog}
     */
    private function applicationWithLog(): array
    {
        $application = Application::factory()->create(['organization_id' => $this->organization->id]);

        return [$application, AuthenticationLog::factory()->create(['user_id' => null, 'application_id' => $application->id])];
    }

    private function assertApplicationGoneAndLogKept(Application $application, AuthenticationLog $log): void
    {
        $this->assertDatabaseMissing('applications', ['id' => $application->id]);
        $this->assertDatabaseHas('authentication_logs', ['id' => $log->id, 'application_id' => null]);
    }

    private function memberWhoSignedIn(): User
    {
        $member = User::factory()->create(['organization_id' => $this->organization->id, 'password' => self::PASSWORD]);
        $this->postJson('/api/v1/auth/login', ['email' => $member->email, 'password' => self::PASSWORD])->assertOk();

        return $member;
    }

    private function deleteThroughTheApi(User $member): void
    {
        $this->actingAsApiUserWithToken($this->createUser(['organization_id' => $this->organization->id], 'Organization Owner'))
            ->deleteJson("/api/v1/users/{$member->id}")
            ->assertNoContent();
    }
}
