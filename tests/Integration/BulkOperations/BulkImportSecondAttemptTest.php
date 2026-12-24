<?php

namespace Tests\Integration\BulkOperations;

use App\Models\BulkImportJob;
use App\Models\Organization;
use App\Models\User;
use Error;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Facades\Validator;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class BulkImportSecondAttemptTest extends IntegrationTestCase
{
    private Organization $organization;

    private User $owner;

    private bool $killed = false;

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        Validator::fakeDnsLookups();
        $this->organization = $this->createOrganization();
        $this->owner = $this->createApiOrganizationOwner(['organization_id' => $this->organization->id]);
    }

    #[Test]
    #[TestWith(['1', '0'])]
    #[TestWith(['0', '0'])]
    #[TestWith(['1', '1'])]
    public function a_worker_that_starts_a_killed_import_again_ends_with_every_user_once(string $skipInvalid, string $updateExisting): void
    {
        config(['queue.default' => 'database']);
        $this->killTheAttemptAt('third@example.com');
        $this->startImport(['first', 'second', 'third'], ['skip_invalid' => $skipInvalid, 'update_existing' => $updateExisting, 'default_role' => 'User']);

        $this->artisan('queue:work', ['--once' => true]);
        $this->assertTrue($this->killed);
        $this->assertSame(BulkImportJob::STATUS_PROCESSING, BulkImportJob::sole()->status);
        $this->assertDatabaseHas('users', ['email' => 'second@example.com']);
        $this->travel(31)->seconds();
        $this->artisan('queue:work', ['--once' => true]);

        $this->assertEveryUserOnce(['first', 'second', 'third']);
    }

    #[Test]
    #[TestWith(['1'])]
    #[TestWith(['0'])]
    public function a_failed_import_that_is_retried_by_hand_ends_with_every_user_once(string $skipInvalid): void
    {
        $this->killTheAttemptAt('third@example.com');
        $this->startImport(['first', 'second', 'third'], ['skip_invalid' => $skipInvalid, 'default_role' => 'User'], 500);
        $job = BulkImportJob::sole();
        $this->assertSame(BulkImportJob::STATUS_FAILED, $job->status);

        $this->postJson("/api/v1/bulk/imports/{$job->id}/retry")->assertOk();

        $this->assertEveryUserOnce(['first', 'second', 'third']);
    }

    #[Test]
    #[TestWith(['1'])]
    #[TestWith(['0'])]
    public function a_second_attempt_still_reports_an_email_that_is_twice_in_the_file(string $skipInvalid): void
    {
        $this->killTheAttemptAt('third@example.com');
        $this->startImport(['first', 'first', 'third'], ['skip_invalid' => $skipInvalid], 500);

        $this->postJson('/api/v1/bulk/imports/'.BulkImportJob::sole()->id.'/retry')->assertOk();

        $job = BulkImportJob::sole();
        $this->assertSame([2, 1, 3], [$job->successful_records, $job->failed_records, $job->processed_records]);
        $this->assertSame([[3, ['A user with this email already exists.']]], array_map(fn (array $error): array => [$error['row'], $error['errors']], $job->errors));
    }

    #[Test]
    public function a_user_whose_email_changed_between_two_attempts_is_not_created_again(): void
    {
        $this->killTheAttemptAt('third@example.com');
        $this->startImport(['first', 'second', 'third'], ['default_role' => 'User'], 500);
        User::where('email', 'first@example.com')->sole()->update(['email' => 'renamed@example.com']);
        User::where('email', 'second@example.com')->sole()->delete();

        $this->postJson('/api/v1/bulk/imports/'.BulkImportJob::sole()->id.'/retry')->assertOk();

        $job = BulkImportJob::sole();
        $this->assertSame([], $job->errors ?? []);
        $this->assertSame([3, 0, 3], [$job->successful_records, $job->failed_records, $job->processed_records]);
        $this->assertDatabaseMissing('users', ['email' => 'first@example.com']);
        $this->assertSoftDeleted('users', ['email' => 'second@example.com']);
    }

    #[Test]
    public function an_attempt_from_before_the_row_numbers_is_recognized_by_email(): void
    {
        $this->killTheAttemptAt('third@example.com');
        $this->startImport(['first', 'second', 'third'], ['default_role' => 'User'], 500);
        User::whereNotNull('bulk_import_job_id')->toBase()->update(['bulk_import_row' => null]);

        $this->postJson('/api/v1/bulk/imports/'.BulkImportJob::sole()->id.'/retry')->assertOk();

        $this->assertEveryUserOnce(['first', 'second', 'third']);
    }

    #[Test]
    public function a_batch_whose_refused_rows_cannot_be_written_is_tried_again(): void
    {
        User::factory()->create(['email' => 'second@example.com']);
        BulkImportJob::updating(function (BulkImportJob $job): void {
            if ($job->isDirty('errors') && $job->errors !== null && ! $this->killed) {
                $this->killed = true;

                throw new RuntimeException('database gone');
            }
        });
        $this->startImport(['first', 'second', 'third'], [], 500);
        $this->assertDatabaseHas('users', ['email' => 'first@example.com']);

        $this->postJson('/api/v1/bulk/imports/'.BulkImportJob::sole()->id.'/retry')->assertOk();

        $job = BulkImportJob::sole();
        $this->assertSame([2, 1, 3], [$job->successful_records, $job->failed_records, $job->processed_records]);
        $this->assertSame([['A user with this email already exists.']], array_column($job->errors, 'errors'));
    }

    #[Test]
    public function a_user_of_another_import_is_a_duplicate(): void
    {
        $this->startImport(['first']);
        $this->startImport(['first', 'second']);

        $job = BulkImportJob::latest('id')->first();
        $this->assertSame([['Email already exists in the system']], array_column($job->errors, 'errors'));
        $this->assertSame([1, 1], [$job->successful_records, $job->failed_records]);
    }

    #[Test]
    public function the_import_of_a_user_stays_out_of_answers_and_does_not_outlive_the_job(): void
    {
        $this->startImport(['first']);
        $user = User::where('email', 'first@example.com')->sole();
        $this->assertSame(BulkImportJob::sole()->id, $user->bulk_import_job_id);
        $this->assertSame(2, $user->bulk_import_row);
        $this->assertArrayNotHasKey('bulk_import_job_id', $user->toArray());
        $this->assertArrayNotHasKey('bulk_import_row', $user->toArray());

        $this->deleteJson('/api/v1/bulk/imports/'.BulkImportJob::sole()->id)->assertOk();

        $this->assertNull($user->refresh()->bulk_import_job_id);
    }

    #[Test]
    public function an_organization_and_the_creator_of_an_import_can_be_deleted_for_good(): void
    {
        $this->startImport(['first']);
        $user = User::where('email', 'first@example.com')->sole();

        $this->organization->forceDelete();
        $this->owner->forceDelete();

        $this->assertDatabaseCount('bulk_import_jobs', 0);
        $this->assertNull($user->refresh()->bulk_import_job_id);
    }

    private function killTheAttemptAt(string $email): void
    {
        User::creating(function (User $user) use ($email): void {
            if ($user->email === $email && ! $this->killed) {
                $this->killed = true;

                throw new Error('killed');
            }
        });
    }

    /**
     * @param  list<string>  $names
     * @param  array<string, string>  $options
     */
    private function startImport(array $names, array $options = [], int $status = 201): void
    {
        $rows = array_map(fn (string $name): string => "{$name}@example.com,{$name}", $names);

        $this->actingAsApiUserWithToken($this->owner, ['users.manage'])
            ->post('/api/v1/bulk/users/import', [
                'file' => UploadedFile::fake()->createWithContent('users.csv', "email,name\n".implode("\n", $rows)),
                ...$options,
            ], ['Accept' => 'application/json'])
            ->assertStatus($status);
    }

    /**
     * @param  list<string>  $names
     */
    private function assertEveryUserOnce(array $names): void
    {
        $job = BulkImportJob::sole();
        $count = count($names);
        $this->assertSame([], $job->errors ?? []);
        $this->assertSame(BulkImportJob::STATUS_COMPLETED, $job->status);
        $this->assertSame([$count, 0, $count], [$job->successful_records, $job->failed_records, $job->processed_records]);

        foreach ($names as $name) {
            $user = User::where('email', "{$name}@example.com")->sole();
            $this->assertCount(1, $this->assignedRolesNamed($user, 'User'));
        }
    }
}
