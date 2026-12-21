<?php

namespace Tests\Integration\Migration;

use App\Models\AccountLockout;
use App\Models\Invitation;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class LowercaseEmailsMigrationTest extends IntegrationTestCase
{
    private const MIGRATION = 'migrations/2026_12_21_201009_lowercase_user_and_invitation_emails.php';

    #[Test]
    public function it_lowercases_existing_emails(): void
    {
        $user = User::factory()->create();
        $invitation = Invitation::factory()->create();
        $this->storeEmail('users', $user->id, 'Alice@Example.com');
        $this->storeEmail('invitations', $invitation->id, 'New.Hire@Example.com');

        $this->migrate();

        $this->assertSame('alice@example.com', $user->fresh()->email);
        $this->assertSame('new.hire@example.com', $invitation->fresh()->email);
    }

    #[Test]
    public function it_refuses_to_migrate_case_colliding_emails_and_names_them(): void
    {
        $first = User::factory()->create(['email' => 'alice@example.com']);
        $second = User::factory()->create();
        $other = User::factory()->create();
        $this->storeEmail('users', $second->id, 'Alice@example.com');
        $this->storeEmail('users', $other->id, 'Bob@example.com');

        try {
            $this->migrate();
            $this->fail('The migration accepted colliding emails.');
        } catch (RuntimeException $exception) {
            $this->assertStringContainsString("{$first->id}, {$second->id}", $exception->getMessage());
        }

        $this->assertSame('Alice@example.com', DB::table('users')->where('id', $second->id)->value('email'));
        $this->assertSame('Bob@example.com', DB::table('users')->where('id', $other->id)->value('email'));
    }

    private function storeEmail(string $table, int $id, string $email): void
    {
        DB::table($table)->where('id', $id)->update(['email' => $email]);
    }

    private function migrate(): void
    {
        (require database_path(self::MIGRATION))->up();
    }

    #[Test]
    public function it_keeps_lockouts_failed_attempts_and_the_newest_reset_link(): void
    {
        $user = User::factory()->create(['email' => 'alice@example.com']);
        $lockout = AccountLockout::create([
            'user_id' => $user->id, 'email' => 'Alice@Example.com', 'ip_address' => '127.0.0.1', 'lockout_type' => 'progressive',
            'attempt_count' => 15, 'locked_at' => now(), 'unlock_at' => now()->addDay(), 'reason' => 'Too many failed attempts',
        ]);
        DB::table('failed_login_attempts')->insert(['email' => 'Alice@Example.com', 'ip_address' => '127.0.0.1', 'attempted_at' => now(), 'created_at' => now(), 'updated_at' => now()]);
        DB::table('password_reset_tokens')->insert([
            ['email' => 'alice@example.com', 'token' => 'older', 'created_at' => now()->subMinutes(20)],
            ['email' => 'Alice@Example.com', 'token' => 'newest', 'created_at' => now()->subMinute()],
            ['email' => 'ALICE@example.com', 'token' => 'oldest', 'created_at' => now()->subMinutes(40)],
            ['email' => 'Bob@example.com', 'token' => 'bob', 'created_at' => now()],
        ]);

        $this->migrate();

        $this->assertSame('alice@example.com', $lockout->fresh()->email);
        $this->assertSame(1, DB::table('failed_login_attempts')->where('email', 'alice@example.com')->count());
        $this->assertEquals(['alice@example.com' => 'newest', 'bob@example.com' => 'bob'], DB::table('password_reset_tokens')->pluck('token', 'email')->all());
    }
}
