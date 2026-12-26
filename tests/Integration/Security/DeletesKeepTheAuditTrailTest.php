<?php

namespace Tests\Integration\Security;

use App\Filament\Resources\ApplicationResource\Pages\ListApplications;
use App\Filament\Resources\UserResource\Pages\ListUsers;
use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\Invitation;
use App\Models\Organization;
use App\Models\User;
use App\Models\Webhook;
use App\Models\WebhookDelivery;
use Closure;
use Filament\Actions\DeleteAction;
use Filament\Actions\DeleteBulkAction;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Queue;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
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
        $this->assertDeletionsRecorded([$member], auth()->user());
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

    #[Test]
    public function a_delete_in_the_panel_records_who_did_it(): void
    {
        [$single, $first, $second] = User::factory()->count(3)->create(['organization_id' => $this->organization->id]);
        $admin = $this->createSuperAdmin();
        $this->actingAs($admin);

        Livewire::test(ListUsers::class)
            ->callTableAction(DeleteAction::class, $single)
            ->callTableBulkAction(DeleteBulkAction::class, [$first, $second]);

        $this->assertDeletionsRecorded([$single, $first, $second], $admin);
    }

    #[Test]
    public function one_user_who_cannot_be_deleted_does_not_stop_a_bulk_delete(): void
    {
        [$first, $stuck, $last] = User::factory()->count(3)->create(['organization_id' => $this->organization->id]);
        $owner = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        User::deleted(fn (User $user) => $user->is($stuck) ? throw new RuntimeException('stuck') : null);

        $this->actingAsApiUserWithToken($owner)
            ->deleteJson("/api/v1/organizations/{$this->organization->id}/bulk/delete-users", ['user_ids' => [$first->id, $stuck->id, $last->id, $owner->id]])
            ->assertOk()
            ->assertJsonPath('message', 'Deleted 2 users, 2 failed')
            ->assertJsonPath('data.deleted_count', 2)
            ->assertJsonPath('data.failed_count', 2)
            ->assertJsonPath('data.failed.*.user_id', [$stuck->id, $owner->id]);

        $this->assertNotSoftDeleted($stuck);
        $this->assertDeletionsRecorded([$first, $last], $owner);
    }

    #[Test]
    public function a_bulk_delete_names_unknown_users_once(): void
    {
        $member = User::factory()->create(['organization_id' => $this->organization->id]);
        $stranger = User::factory()->create(['organization_id' => Organization::factory()->create()->id]);

        $this->actingAsApiUserWithToken($this->createUser(['organization_id' => $this->organization->id], 'Organization Owner'))
            ->deleteJson("/api/v1/organizations/{$this->organization->id}/bulk/delete-users", ['user_ids' => [$member->id, $stranger->id, $stranger->id, 999999]])
            ->assertOk()
            ->assertJsonPath('message', 'Deleted 1 users, 2 failed')
            ->assertJsonPath('data.failed.*.user_id', [$stranger->id, 999999]);

        $this->assertNotSoftDeleted($stranger);
    }

    #[Test]
    public function a_webhook_that_cannot_be_queued_does_not_make_a_deletion_fail(): void
    {
        Exceptions::fake();
        $member = User::factory()->create(['organization_id' => $this->organization->id]);
        [$broken, $working] = Webhook::factory()->count(2)->create(['organization_id' => $this->organization->id, 'events' => ['user.deleted'], 'is_active' => true]);
        WebhookDelivery::creating(fn (WebhookDelivery $delivery) => $delivery->webhook_id === $broken->id ? throw new RuntimeException('queue is down') : null);
        Queue::fake();

        $this->actingAsApiUserWithToken($this->createUser(['organization_id' => $this->organization->id], 'Organization Owner'))
            ->deleteJson("/api/v1/organizations/{$this->organization->id}/bulk/delete-users", ['user_ids' => [$member->id]])
            ->assertOk()
            ->assertJsonPath('data.deleted_count', 1)
            ->assertJsonPath('data.failed', []);

        $this->assertSoftDeleted($member);
        $this->assertSame([$working->id], WebhookDelivery::pluck('webhook_id')->all());
        Exceptions::assertReported(fn (RuntimeException $e): bool => $e->getMessage() === 'queue is down');
    }

    #[Test]
    public function a_user_is_not_deleted_when_the_deletion_cannot_be_recorded(): void
    {
        $member = User::factory()->create(['organization_id' => $this->organization->id]);
        $this->actingAs($this->createSuperAdmin());
        AuthenticationLog::creating(fn () => throw new RuntimeException('log is down'));

        $this->assertThrows(fn () => Livewire::test(ListUsers::class)->callTableAction(DeleteAction::class, $member), RuntimeException::class, 'log is down');

        $this->assertNotSoftDeleted($member);
    }

    #[Test]
    public function a_bulk_delete_records_every_deletion(): void
    {
        [$first, $second] = User::factory()->count(2)->create(['organization_id' => $this->organization->id]);
        $owner = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');

        $this->actingAsApiUserWithToken($owner)
            ->deleteJson("/api/v1/organizations/{$this->organization->id}/bulk/delete-users", ['user_ids' => [$first->id, $second->id, $owner->id], 'reason' => 'left the company'])
            ->assertOk()
            ->assertJsonPath('data.deleted_count', 2);

        $this->assertDeletionsRecorded([$first, $second], $owner);
        $this->assertSame(['left the company'], AuthenticationLog::where('event', 'user_deleted_by_admin')->get()->pluck('metadata.reason')->unique()->all());
    }

    #[Test]
    public function an_organization_with_more_applications_than_one_page_can_be_deleted_for_good(): void
    {
        $columns = Arr::except(Application::factory()->create(['organization_id' => $this->organization->id])->getAttributes(), ['id']);
        $rows = array_map(fn (int $number): array => [...$columns, 'client_id' => "bulk-{$number}", 'passport_client_id' => null], range(1, 1000));
        foreach (array_chunk($rows, 100) as $chunk) {
            DB::table('applications')->insert($chunk);
        }
        $last = Application::query()->latest('id')->firstOrFail();
        $log = AuthenticationLog::factory()->create(['user_id' => null, 'application_id' => $last->id]);

        $this->organization->forceDelete();

        $this->assertApplicationGoneAndLogKept($last, $log);
    }

    #[Test]
    public function the_row_is_locked_before_its_traces_are_detached(): void
    {
        [$application] = $this->applicationWithLog();
        $user = User::factory()->create(['organization_id' => $this->organization->id]);

        $this->assertLockedFirst('applications', fn () => $application->delete());
        $this->assertLockedFirst('users', fn () => $user->forceDeleteKeepingTraces());
    }

    /**
     * @param  list<User>  $deleted
     */
    private function assertDeletionsRecorded(array $deleted, User $by): void
    {
        $entries = AuthenticationLog::where('event', 'user_deleted_by_admin')->orderBy('user_id')->get();

        $this->assertSame(array_column($deleted, 'id'), $entries->pluck('user_id')->all());
        $this->assertSame([$by->id], $entries->pluck('metadata.performed_by')->unique()->all());
    }

    private function assertLockedFirst(string $table, Closure $delete): void
    {
        DB::flushQueryLog();
        DB::enableQueryLog();
        $delete();
        $first = DB::getQueryLog()[0]['query'];
        DB::disableQueryLog();

        $this->assertStringStartsWith("select * from \"{$table}\"", $first);
        if (DB::getDriverName() === 'pgsql') {
            $this->assertStringEndsWith('for update', $first);
        }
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
