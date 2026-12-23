<?php

namespace Tests\Integration\Security;

use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\SocialAccount;
use App\Models\User;
use App\Services\Auth\SocialLoginState;
use Illuminate\Support\Facades\Config;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class RefusedSocialLoginIsLoggedTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    protected function setUp(): void
    {
        parent::setUp();

        Config::set('services.google', ['client_id' => 'google-client', 'client_secret' => 'secret', 'redirect' => 'http://localhost/callback']);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, bool, bool}>
     */
    public static function refusals(): array
    {
        return [
            'api, deactivated' => ['/api/v1/auth/social/google/callback', ['is_active' => false], false, false],
            'api, must set up mfa and is not linked' => ['/api/v1/auth/social/google/callback', [], true, false],
            'panel, deactivated' => ['/auth/social/google/callback', ['is_active' => false], false, false],
            'panel, uses mfa' => ['/auth/social/google/callback', ['mfa_methods' => ['totp']], false, false],
            'panel, no access' => ['/auth/social/google/callback', [], false, false],
            'hosted, deactivated' => ['/auth/social/google/callback', ['is_active' => false], false, true],
        ];
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    #[Test]
    #[DataProvider('refusals')]
    public function a_refused_sign_in_of_a_known_user_is_logged_once_as_a_failure(string $callback, array $attributes, bool $mustSetUpMfa, bool $hosted): void
    {
        $user = User::factory()->create(['organization_id' => Organization::factory()->create(['settings' => ['require_mfa' => $mustSetUpMfa]])->id, 'mfa_methods' => null, ...$attributes]);
        if ($hosted) {
            SocialAccount::create(['user_id' => $user->id, 'provider' => 'google', 'provider_id' => 'google-known', 'email' => $user->email]);
        }
        $state = $hosted ? $this->issueHostedState() : $this->issueSocialState('google');
        $this->signInThroughFakedSocialiteAs('google', 'google-known', $user->email, ['email_verified' => true]);

        $this->get($callback.'?state='.$state);

        $log = AuthenticationLog::where('user_id', $user->id)->whereIn('event', AuthenticationLog::FAILED_SIGN_INS)->sole();
        $this->assertSame(['social_login_failed', false], [$log->event, $log->success]);
        $this->assertDatabaseMissing('authentication_logs', ['event' => 'social_login_success']);
    }

    #[Test]
    public function an_invalid_state_writes_no_log_entry(): void
    {
        $this->signInThroughFakedSocialiteAs('google', 'google-stranger', 'stranger@example.com');

        $this->getJson('/api/v1/auth/social/google/callback?state=forged')->assertStatus(400);

        $this->assertDatabaseEmpty('authentication_logs');
    }

    private function issueHostedState(): string
    {
        request()->setLaravelSession($this->app['session.store']);

        return app(SocialLoginState::class)->issue('google', null, '/oauth/authorize?client_id=any');
    }

    #[Test]
    #[DataProvider('callbacks')]
    public function a_second_account_of_the_same_provider_is_logged_once_as_a_failure(string $callback): void
    {
        $user = $this->createUser(['mfa_methods' => null], 'Organization Owner');
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'google', 'provider_id' => 'google-first', 'email' => $user->email]);
        $this->signInThroughFakedSocialiteAs('google', 'google-second', $user->email, ['email_verified' => true]);

        $this->get($callback.'?state='.$this->issueSocialState('google'));

        $log = AuthenticationLog::where('user_id', $user->id)->sole();
        $this->assertSame(['social_login_failed', false], [$log->event, $log->success]);
        $this->assertSame(['google-first'], SocialAccount::where('user_id', $user->id)->pluck('provider_id')->all());
        $this->assertGuest('web');
    }

    /**
     * @return array<string, array{string}>
     */
    public static function callbacks(): array
    {
        return ['api' => ['/api/v1/auth/social/google/callback'], 'panel' => ['/auth/social/google/callback']];
    }
}
