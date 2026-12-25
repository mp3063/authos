<?php

namespace Tests\Integration\Auth;

use App\Models\AccountLockout;
use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\SecurityIncident;
use App\Models\User;
use Illuminate\Console\Scheduling\Event;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Notification;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class PurgeUnconfirmedUsersTest extends IntegrationTestCase
{
    private const string EMAIL = 'never-confirmed@example.com';

    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        Mail::fake();
        Notification::fake();
        $this->organization = Organization::factory()->openToSignUp()->create(['slug' => 'alaska']);
    }

    #[Test]
    public function an_account_never_confirmed_goes_and_its_address_is_free_again(): void
    {
        $member = $this->signUp();
        $this->postJson('/api/v1/auth/login', ['email' => self::EMAIL, 'password' => 'Str0ng!Passw0rd#2026'])->assertForbidden();
        $logs = AuthenticationLog::where('user_id', $member->id)->pluck('id');
        $this->assertNotEmpty($logs);
        $this->travel(31)->days();

        $this->artisan('users:purge-unconfirmed')->expectsOutputToContain('Deleted 1 accounts')->assertSuccessful();

        $this->assertDatabaseMissing('users', ['id' => $member->id]);
        $this->assertDatabaseMissing('model_has_roles', ['model_id' => $member->id]);
        $this->assertDatabaseMissing('user_consents', ['user_id' => $member->id]);
        $this->assertSame($logs->count(), AuthenticationLog::whereKey($logs)->whereNull('user_id')->count());
        $this->signUp();
    }

    #[Test]
    public function the_traces_of_an_attack_stay(): void
    {
        $member = $this->signUp();
        $incident = SecurityIncident::factory()->create(['user_id' => $member->id, 'organization_id' => $this->organization->id]);
        $lockout = AccountLockout::factory()->create(['user_id' => $member->id]);
        $this->travel(31)->days();

        $this->artisan('users:purge-unconfirmed')->assertSuccessful();

        $this->assertDatabaseMissing('users', ['id' => $member->id]);
        $this->assertDatabaseHas('security_incidents', ['id' => $incident->id, 'user_id' => null, 'organization_id' => $this->organization->id]);
        $this->assertDatabaseHas('account_lockouts', ['id' => $lockout->id, 'user_id' => null]);
    }

    #[Test]
    public function an_account_stays_while_the_link_it_was_sent_last_is_valid(): void
    {
        $member = $this->signUp();
        $this->travel(31)->days();
        $this->postJson('/api/v1/auth/login', ['email' => self::EMAIL, 'password' => 'Str0ng!Passw0rd#2026'])->assertForbidden();
        $this->travel(23)->hours();

        $this->artisan('users:purge-unconfirmed')->expectsOutputToContain('Deleted 0 accounts')->assertSuccessful();
        $this->assertDatabaseHas('users', ['id' => $member->id]);

        $this->travel(2)->hours();
        $this->artisan('users:purge-unconfirmed')->expectsOutputToContain('Deleted 1 accounts')->assertSuccessful();
    }

    #[Test]
    public function an_account_that_cannot_be_deleted_does_not_hold_up_the_others(): void
    {
        $stuck = $this->signUp();
        $other = $this->signUp('second@example.com');
        User::deleting(fn (User $user) => $user->id === $stuck->id ? throw new RuntimeException('stuck') : null);
        $this->travel(31)->days();

        $this->artisan('users:purge-unconfirmed')->expectsOutputToContain('Deleted 1 accounts')->expectsOutputToContain('1 accounts could not be deleted')->assertFailed();

        $this->assertDatabaseHas('users', ['id' => $stuck->id]);
        $this->assertDatabaseMissing('users', ['id' => $other->id]);
    }

    #[Test]
    #[TestWith(['recent'])]
    #[TestWith(['confirmed'])]
    #[TestWith(['changed the email'])]
    #[TestWith(['made by an administrator'])]
    #[TestWith(['deleted by an administrator'])]
    public function everybody_else_stays(string $case): void
    {
        $member = $case === 'made by an administrator' ? User::factory()->unverified()->create() : $this->signUp();
        match ($case) {
            'confirmed' => $member->update(['email_verified_at' => now()]),
            'changed the email' => tap($member)->update(['email_verified_at' => now()])->update(['email' => 'other@example.com']),
            'deleted by an administrator' => $member->delete(),
            default => null,
        };
        $this->travel($case === 'recent' ? 29 : 31)->days();

        $this->artisan('users:purge-unconfirmed')->expectsOutputToContain('Deleted 0 accounts')->assertSuccessful();

        $this->assertDatabaseHas('users', ['id' => $member->id]);
    }

    #[Test]
    public function an_account_confirmed_while_the_command_runs_stays(): void
    {
        $member = $this->signUp();
        $this->travel(31)->days();
        $confirmed = false;
        DB::listen(function ($query) use ($member, &$confirmed): void {
            if (! $confirmed && str_contains($query->sql, 'must_confirm_email')) {
                $confirmed = true;
                DB::table('users')->where('id', $member->id)->update(['must_confirm_email' => false, 'email_verified_at' => now()]);
            }
        });

        $this->artisan('users:purge-unconfirmed')->expectsOutputToContain('Deleted 0 accounts')->assertSuccessful();

        $this->assertDatabaseHas('users', ['id' => $member->id]);
    }

    #[Test]
    public function a_dry_run_deletes_nothing_and_the_age_has_a_lower_limit(): void
    {
        $member = $this->signUp();
        $this->travel(8)->days();

        $this->artisan('users:purge-unconfirmed', ['--days' => 7, '--dry-run' => true])->expectsOutputToContain('Would delete 1 accounts')->assertSuccessful();
        $this->artisan('users:purge-unconfirmed', ['--days' => 0])->assertFailed();

        $this->assertDatabaseHas('users', ['id' => $member->id]);
    }

    #[Test]
    public function it_runs_every_day(): void
    {
        $event = collect($this->app->make(Schedule::class)->events())->sole(fn (Event $event): bool => str_contains((string) $event->command, 'users:purge-unconfirmed'));

        $this->assertSame('30 4 * * *', $event->expression);
        $this->assertTrue($event->onOneServer);
    }

    private function signUp(string $email = self::EMAIL): User
    {
        $this->postJson('/api/v1/auth/register', [
            'name' => 'New Member',
            'email' => $email,
            'password' => 'Str0ng!Passw0rd#2026',
            'password_confirmation' => 'Str0ng!Passw0rd#2026',
            'organization_slug' => 'alaska',
            'terms_accepted' => true,
        ])->assertCreated();

        return User::where('email', $email)->sole();
    }
}
