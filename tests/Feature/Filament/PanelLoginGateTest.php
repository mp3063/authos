<?php

namespace Tests\Feature\Filament;

use App\Filament\Pages\Auth\Login;
use App\Models\AccountLockout;
use App\Models\IpBlocklist;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Support\Arr;
use Livewire\Features\SupportTesting\Testable;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\PermissionRegistrar;
use Tests\Integration\IntegrationTestCase;

class PanelLoginGateTest extends IntegrationTestCase
{
    #[Test]
    public function it_refuses_a_blocked_ip_on_the_panel_login(): void
    {
        $user = $this->panelUser();
        IpBlocklist::create([
            'ip_address' => '127.0.0.1',
            'block_type' => 'manual',
            'reason' => 'Test block',
            'blocked_at' => now(),
            'is_active' => true,
        ]);

        $this->submitLogin($user->email, 'password')->assertHasErrors(['data.email']);

        $this->assertGuest();
    }

    #[Test]
    public function it_refuses_a_locked_out_account_on_the_panel_login(): void
    {
        $user = $this->panelUser();
        AccountLockout::create([
            'user_id' => $user->id,
            'email' => $user->email,
            'ip_address' => '127.0.0.1',
            'lockout_type' => 'progressive',
            'attempt_count' => 5,
            'locked_at' => now(),
            'unlock_at' => now()->addMinutes(30),
            'reason' => 'Too many failed attempts',
        ]);

        $this->submitLogin($user->email, 'password')->assertHasErrors(['data.email']);

        $this->assertGuest();
    }

    #[Test]
    public function it_records_a_failed_panel_password_for_lockout(): void
    {
        $user = $this->panelUser();

        $this->submitLogin($user->email, 'wrong-password')->assertHasErrors(['data.email']);

        $this->assertDatabaseHas('failed_login_attempts', [
            'email' => $user->email,
            'attempt_type' => 'password',
            'failure_reason' => 'invalid_credentials',
        ]);
        $this->assertDatabaseHas('authentication_logs', ['user_id' => $user->id, 'event' => 'login_failed']);
    }

    #[Test]
    public function it_does_not_count_a_correct_password_refused_by_panel_access_toward_lockout(): void
    {
        $member = User::factory()->create(['organization_id' => Organization::factory()->create()->id]);

        foreach (range(1, 5) as $attempt) {
            $this->submitLogin($member->email, 'password')->assertHasErrors(['data.email']);
        }

        $this->assertGuest();
        $this->assertDatabaseMissing('failed_login_attempts', ['email' => $member->email]);
        $this->assertDatabaseMissing('account_lockouts', ['email' => $member->email]);
        $this->assertDatabaseHas('authentication_logs', ['user_id' => $member->id, 'event' => 'panel_access_denied']);
    }

    #[Test]
    public function it_records_a_failed_panel_mfa_code(): void
    {
        $user = $this->panelUser(withMfa: true);

        $this->submitLogin($user->email, 'password')
            ->set('data.multiFactor.app.code', '000000')
            ->call('authenticate')
            ->assertHasErrors();

        $this->assertGuest();
        $this->assertDatabaseHas('failed_login_attempts', [
            'email' => $user->email,
            'attempt_type' => 'mfa',
            'failure_reason' => 'mfa_invalid_code',
        ]);
    }

    #[Test]
    public function it_signs_in_an_active_admin_as_before(): void
    {
        $user = $this->panelUser();

        $this->submitLogin($user->email, 'password')->assertHasNoErrors()->assertRedirect(url('/admin'));

        $this->assertAuthenticatedAs($user);
        $this->assertDatabaseHas('authentication_logs', ['user_id' => $user->id, 'event' => 'login_success']);
    }

    #[Test]
    public function it_signs_in_a_super_admin_without_organization(): void
    {
        $superAdmin = $this->createSuperAdmin();
        $superAdmin->update(['organization_id' => null]);
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);

        $this->submitLogin($superAdmin->email, 'password')->assertHasNoErrors();

        $this->assertAuthenticatedAs($superAdmin->fresh());
    }

    private function panelUser(bool $withMfa = false): User
    {
        $mfaAttributes = $withMfa
            ? Arr::only(User::factory()->withMfa()->raw(), ['two_factor_secret', 'two_factor_confirmed_at', 'two_factor_recovery_codes', 'mfa_methods'])
            : [];

        $user = $this->createUser(['organization_id' => Organization::factory()->create()->id, ...$mfaAttributes], 'Organization Owner');
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);

        return $user->fresh();
    }

    private function submitLogin(string $email, string $password): Testable
    {
        return Livewire::test(Login::class)
            ->fillForm(['email' => $email, 'password' => $password])
            ->call('authenticate');
    }
}
