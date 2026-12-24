<?php

namespace Tests\Integration;

use App\Services\Auth\SocialLoginState;
use App\Services\Auth\SocialSignUp;
use App\Services\SocialAuthService;
use Illuminate\Http\RedirectResponse;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\Two\User as SocialiteTwoUser;
use Mockery;

trait FakesSocialiteUsers
{
    /**
     * @var array<string, SocialiteTwoUser>
     */
    private array $socialiteUsers = [];

    /**
     * @var list<string>
     */
    private array $socialiteRedirectUrls = [];

    /**
     * @param  array<string, mixed>  $raw
     */
    protected function signInThroughFakedSocialiteAs(string $provider, string $providerId, string $email, array $raw = []): void
    {
        $this->useRealSocialAuthService();

        $socialUser = (new SocialiteTwoUser)
            ->setRaw(['id' => $providerId, ...$raw])
            ->map(['id' => $providerId, 'name' => array_key_exists('name', $raw) ? $raw['name'] : 'Social User', 'email' => $email, 'nickname' => $raw['login'] ?? null, 'avatar' => null])
            ->setToken('provider-token');

        $alreadyFaked = isset($this->socialiteUsers[$provider]);
        $this->socialiteUsers[$provider] = $socialUser;

        if ($alreadyFaked) {
            return;
        }

        $driver = Mockery::mock();
        $driver->shouldReceive('stateless', 'scopes')->andReturnSelf();
        $sent = [];
        $driver->shouldReceive('with')->andReturnUsing(function (array $parameters) use ($driver, &$sent) {
            $sent = $parameters;

            return $driver;
        });
        $driver->shouldReceive('redirectUrl')->andReturnUsing(function (string $url) use ($driver) {
            $this->socialiteRedirectUrls[] = $url;

            return $driver;
        });
        $driver->shouldReceive('redirect')->andReturnUsing(function () use (&$sent): RedirectResponse {
            return new RedirectResponse('https://provider.test/authorize?'.http_build_query($sent));
        });
        $driver->shouldReceive('user')->andReturnUsing(fn (): SocialiteTwoUser => $this->socialiteUsers[$provider]);
        Socialite::shouldReceive('driver')->with($provider)->andReturn($driver);
    }

    protected function issueSocialState(string $provider, ?string $organizationSlug = null, bool $termsAccepted = false): string
    {
        request()->setLaravelSession($this->app['session.store']);

        return app(SocialLoginState::class)->issue($provider, new SocialSignUp($organizationSlug, termsAccepted: $termsAccepted), null);
    }

    protected function useRealSocialAuthService(): void
    {
        $this->app->forgetInstance(SocialAuthService::class);
    }
}
