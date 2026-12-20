<?php

namespace Tests\Integration\Auth;

use App\Services\Auth\SocialLoginState;
use App\Services\SocialAuthService;
use Illuminate\Support\Facades\Config;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\Two\TwitterProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class TwitterSignInTest extends IntegrationTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Config::set('services.twitter', ['client_id' => 'twitter-client', 'client_secret' => 'secret', 'redirect' => 'http://localhost/auth/social/twitter/callback']);
    }

    #[Test]
    public function twitter_uses_the_oauth2_driver(): void
    {
        $this->assertInstanceOf(TwitterProvider::class, Socialite::driver('twitter'));
    }

    #[Test]
    public function twitter_requires_state_like_other_providers(): void
    {
        $this->assertTrue(SocialLoginState::isRequiredFor('twitter'));
    }

    #[Test]
    public function twitter_redirect_carries_state_and_a_pkce_challenge_without_a_session(): void
    {
        $this->app->forgetInstance(SocialAuthService::class);
        $url = app(SocialAuthService::class)->getRedirectUrl('twitter');

        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $this->assertSame('S256', $query['code_challenge_method'] ?? null);
        $stateData = cache()->get('oauth_state:'.$query['state']);
        $this->assertSame(
            rtrim(strtr(base64_encode(hash('sha256', $stateData['code_verifier'], true)), '+/', '-_'), '='),
            $query['code_challenge'],
        );
    }
}
