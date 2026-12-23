<?php

namespace Tests\Integration\Security;

use App\Filament\Pages\Auth\Login;
use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\User;
use Filament\Facades\Filament;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Hash;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\PermissionRegistrar;
use Tests\Integration\IntegrationTestCase;

class SignInWithACodeTest extends IntegrationTestCase
{
    private const string PASSWORD = 'secret-password';

    /**
     * @return array<string, array{string}>
     */
    public static function signIns(): array
    {
        return ['api' => ['api'], 'hosted' => ['hosted'], 'hosted, with mfa setup' => ['setup']];
    }

    #[Test]
    #[DataProvider('signIns')]
    public function a_sign_in_with_a_code_says_so_in_its_log_row(string $signIn): void
    {
        $user = $this->userFor($signIn);

        $this->enterCode($signIn, $user, $this->enterPassword($signIn, $user));

        $log = AuthenticationLog::where('user_id', $user->id)->where('event', 'login_success')->sole();
        $this->assertTrue($log->metadata['mfa_verified'] ?? false);
    }

    #[Test]
    #[DataProvider('signIns')]
    public function a_user_deactivated_before_the_code_leaves_one_failure(string $signIn): void
    {
        $user = $this->userFor($signIn);
        $token = $this->enterPassword($signIn, $user);
        $user->update(['is_active' => false]);

        $this->enterCode($signIn, $user, $token);

        $log = AuthenticationLog::where('user_id', $user->id)->whereIn('event', AuthenticationLog::FAILED_SIGN_INS)->sole();
        $this->assertSame(['login_blocked', false], [$log->event, $log->success]);
        $this->assertDatabaseMissing('authentication_logs', ['user_id' => $user->id, 'event' => 'login_success']);
    }

    #[Test]
    public function a_panel_sign_in_says_whether_a_code_was_given(): void
    {
        foreach ([true, false] as $withCode) {
            $mfa = $withCode ? Arr::only(User::factory()->withMfa()->raw(), ['two_factor_secret', 'two_factor_confirmed_at', 'two_factor_recovery_codes', 'mfa_methods']) : ['mfa_methods' => null];
            $user = $this->createUser(['password' => Hash::make(self::PASSWORD), ...$mfa], 'Organization Owner');
            app(PermissionRegistrar::class)->setPermissionsTeamId(null);

            $login = Livewire::test(Login::class)->fillForm(['email' => $user->email, 'password' => self::PASSWORD])->call('authenticate');
            if ($withCode) {
                $login->set('data.multiFactor.app.code', $this->totpCodeFor($user))->call('authenticate');
            }

            $log = AuthenticationLog::where('user_id', $user->id)->where('event', 'login_success')->sole();
            $this->assertSame($withCode, $log->metadata['mfa_verified'] ?? false);
            Filament::auth()->logout();
        }
    }

    private function userFor(string $signIn): User
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => $signIn === 'setup']]);
        $factory = $signIn === 'setup' ? User::factory()->state(['mfa_methods' => null]) : User::factory()->withMfa();

        return $factory->create(['organization_id' => $organization->id, 'password' => Hash::make(self::PASSWORD)]);
    }

    private function enterPassword(string $signIn, User $user): ?string
    {
        $form = ['email' => $user->email, 'password' => self::PASSWORD];

        if ($signIn === 'api') {
            return $this->postJson('/api/v1/auth/login', $form)->json('challenge_token');
        }

        $this->post('/login', $form);
        if ($signIn === 'setup') {
            $this->get('/mfa/setup')->assertOk();
        }

        return null;
    }

    private function enterCode(string $signIn, User $user, ?string $challengeToken): void
    {
        $code = $this->totpCodeFor($user->fresh());

        match ($signIn) {
            'api' => $this->postJson('/api/v1/auth/mfa/verify', ['challenge_token' => $challengeToken, 'totp_code' => $code]),
            'hosted' => $this->post('/login/mfa', ['code' => $code]),
            'setup' => $this->post('/mfa/setup', ['code' => $code]),
        };
    }
}
