<?php

namespace Tests\Integration\Organizations;

use App\Models\AuditExport;
use App\Models\AuthenticationLog;
use App\Models\Invitation;
use App\Models\User;
use App\Services\SocialAuthService;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Storage;
use PhpOffice\PhpSpreadsheet\IOFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class LastLoginTest extends IntegrationTestCase
{
    private User $owner;

    private User $member;

    protected function setUp(): void
    {
        parent::setUp();

        $this->owner = $this->createApiOrganizationOwner(['organization_id' => $this->createOrganization()->id]);
        $this->member = User::factory()->create(['organization_id' => $this->owner->organization_id]);
        $this->signIn($this->member, '2026-11-03 10:00:00');
        $this->signIn($this->member, '2026-12-01 08:30:00');
    }

    private function signIn(User $user, string $time): void
    {
        $this->travelTo($time, fn () => $this->postJson('/api/v1/auth/login', ['email' => $user->email, 'password' => 'password'])->assertOk());
    }

    #[Test]
    public function the_user_list_shows_the_latest_sign_in(): void
    {
        $users = $this->actingAs($this->owner, 'api')
            ->getJson("/api/v1/organizations/{$this->owner->organization_id}/users")
            ->assertOk()
            ->json('data');

        $this->assertSame(
            [$this->member->id => '2026-12-01T08:30:00.000000Z', $this->owner->id => null],
            collect($users)->sortByDesc('id')->pluck('last_login_at', 'id')->all(),
        );
    }

    #[Test]
    public function a_single_user_shows_the_latest_sign_in(): void
    {
        $this->actingAs($this->owner, 'api')
            ->getJson("/api/v1/users/{$this->member->id}")
            ->assertOk()
            ->assertJsonPath('data.last_login_at', '2026-12-01T08:30:00.000000Z');
    }

    #[Test]
    #[DataProvider('orders')]
    public function the_user_list_sorts_by_the_latest_sign_in_and_puts_users_without_one_last(string $order, array $expected): void
    {
        $earlier = User::factory()->create(['organization_id' => $this->owner->organization_id]);
        $this->signIn($earlier, '2026-10-01 09:00:00');

        $ids = $this->actingAs($this->owner, 'api')
            ->getJson("/api/v1/organizations/{$this->owner->organization_id}/users?sort=last_login_at&order={$order}")
            ->assertOk()
            ->json('data.*.id');

        $users = ['earlier' => $earlier->id, 'member' => $this->member->id, 'owner' => $this->owner->id];
        $this->assertSame(array_map(fn (string $name): int => $users[$name], $expected), $ids);
    }

    /**
     * @return array<string, array{string, array<int, string>}>
     */
    public static function orders(): array
    {
        return ['asc' => ['asc', ['earlier', 'member', 'owner']], 'desc' => ['desc', ['member', 'earlier', 'owner']]];
    }

    #[Test]
    public function registering_with_an_invitation_counts_as_the_first_sign_in(): void
    {
        $this->travelTo('2026-12-06 07:00:00');
        $invitation = Invitation::factory()->create(['organization_id' => $this->owner->organization_id, 'inviter_id' => $this->owner->id, 'email' => 'new@example.com', 'role' => 'User', 'expires_at' => now()->addDay()]);

        $this->postJson('/api/v1/auth/register', [
            'name' => 'New user',
            'email' => 'new@example.com',
            'password' => 'Str0ng-Passw0rd!x',
            'password_confirmation' => 'Str0ng-Passw0rd!x',
            'invitation_token' => $invitation->token,
            'terms_accepted' => true,
        ])->assertCreated();

        $this->assertSame('2026-12-06 07:00:00', User::query()->withLastLogin()->where('email', 'new@example.com')->sole()->last_login_at?->toDateTimeString());
    }

    #[Test]
    public function a_password_reset_that_signs_in_counts(): void
    {
        $token = 'reset-token-1234567890';
        DB::table('password_reset_tokens')->insert(['email' => $this->member->email, 'token' => Hash::make($token), 'created_at' => now()]);

        $this->postJson('/api/v1/auth/password/reset', [
            'email' => $this->member->email,
            'token' => $token,
            'password' => 'Str0ng-Passw0rd!x',
            'password_confirmation' => 'Str0ng-Passw0rd!x',
        ])->assertOk();

        $this->assertSame(3, $this->member->authenticationLogs()->where('event', 'login_success')->count());
    }

    #[Test]
    public function a_social_sign_in_without_a_user_agent_counts(): void
    {
        request()->headers->remove('User-Agent');

        app(SocialAuthService::class)->logAuthentication($this->owner, 'google', true);

        $this->assertNotNull(User::query()->withLastLogin()->findOrFail($this->owner->id)->last_login_at);
    }

    #[Test]
    #[DataProvider('events')]
    public function only_a_successful_sign_in_counts(string $event, bool $counts): void
    {
        AuthenticationLog::factory()->create(['user_id' => $this->owner->id, 'event' => $event, 'created_at' => '2026-12-05 12:00:00']);

        $lastLogin = User::query()->withLastLogin()->findOrFail($this->owner->id)->last_login_at;

        $this->assertSame($counts ? '2026-12-05 12:00:00' : null, $lastLogin?->toDateTimeString());
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function events(): array
    {
        return [
            'password' => ['login_success', true],
            'social' => ['social_login_success', true],
            'sso' => ['sso_login_success', true],
            'failed' => ['login_failed', false],
            'logout' => ['logout', false],
        ];
    }

    #[Test]
    #[DataProvider('formats')]
    public function the_user_export_shows_the_latest_sign_in(string $format): void
    {
        Storage::fake('local');

        $this->actingAs($this->owner, 'api')
            ->postJson("/api/v1/organizations/{$this->owner->organization_id}/bulk/export-users", ['format' => $format])
            ->assertOk();

        [$path] = Storage::disk('local')->files('exports');
        $rows = IOFactory::load(Storage::disk('local')->path($path))->getActiveSheet()->toArray();
        $lastLogins = array_column(array_slice($rows, 1), array_search('Last Login', $rows[0], true), array_search('Email', $rows[0], true));
        $this->assertSame('Never', $lastLogins[$this->owner->email]);
        $this->assertSame('2026-12-01 08:30:00', $lastLogins[$this->member->email]);
    }

    #[Test]
    public function the_organization_export_shows_the_latest_sign_in(): void
    {
        Storage::fake('local');

        $exportId = $this->actingAs($this->owner, 'api')
            ->postJson("/api/v1/organizations/{$this->owner->organization_id}/export", ['format' => 'json', 'data_type' => 'users'])
            ->assertOk()
            ->json('data.export_id');

        $rows = json_decode((string) Storage::disk('local')->get(AuditExport::findOrFail($exportId)->file_path), true);
        $this->assertSame('2026-12-01T08:30:00+00:00', array_column($rows, 'last_login_at', 'id')[$this->member->id]);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function formats(): array
    {
        return ['csv' => ['csv'], 'xlsx' => ['xlsx']];
    }
}
