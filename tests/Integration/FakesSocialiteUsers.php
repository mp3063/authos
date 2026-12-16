<?php

namespace Tests\Integration;

use App\Services\Auth\SocialLoginState;
use App\Services\SocialAuthService;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\Two\User as SocialiteTwoUser;
use Mockery;

trait FakesSocialiteUsers
{
    /**
     * @param  array<string, mixed>  $raw
     */
    protected function signInThroughFakedSocialiteAs(string $provider, string $providerId, string $email, array $raw = []): void
    {
        $this->useRealSocialAuthService();

        $socialUser = (new SocialiteTwoUser)
            ->setRaw(['id' => $providerId, ...$raw])
            ->map(['id' => $providerId, 'name' => 'Social User', 'email' => $email, 'nickname' => null, 'avatar' => null])
            ->setToken('provider-token');

        $driver = Mockery::mock();
        $driver->shouldReceive('stateless')->andReturnSelf();
        $driver->shouldReceive('user')->andReturn($socialUser);
        Socialite::shouldReceive('driver')->with($provider)->andReturn($driver);
    }

    protected function issueSocialState(string $provider, ?string $organizationSlug = null): string
    {
        request()->setLaravelSession($this->app['session.store']);

        return app(SocialLoginState::class)->issue($provider, $organizationSlug, null);
    }

    protected function useRealSocialAuthService(): void
    {
        $this->app->forgetInstance(SocialAuthService::class);
    }
}
