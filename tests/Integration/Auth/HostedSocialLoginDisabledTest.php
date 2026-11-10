<?php

namespace Tests\Integration\Auth;

use App\Models\SocialAccount;
use App\Models\User;
use App\Services\SocialAuthService;
use Laravel\Socialite\Facades\Socialite;
use Mockery\MockInterface;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class HostedSocialLoginDisabledTest extends IntegrationTestCase
{
    private const HOSTED_FAILURE = 'We could not sign you in with that provider. Please try again.';

    protected function setUp(): void
    {
        parent::setUp();

        config(['services.google' => [
            'client_id' => 'google-client-id',
            'client_secret' => 'google-client-secret',
            'redirect' => url('/auth/social/google/callback'),
        ]]);
    }

    #[Test]
    public function it_is_off_by_default_and_shows_no_social_buttons(): void
    {
        $this->partialMock(SocialAuthService::class, fn (MockInterface $mock) => $mock->shouldReceive('getAvailableProviders')->andReturn([
            'google' => ['name' => 'Google', 'enabled' => true, 'icon' => 'fab fa-google', 'color' => '#db4437'],
        ]));

        $response = $this->withSession(['url.intended' => $this->authorizeUrl()])->get('/login');

        $this->assertFalse(config('services.hosted_social_login'));
        $response->assertOk()->assertDontSee('/auth/social/');
    }

    #[Test]
    public function it_refuses_to_start_a_hosted_social_sign_in(): void
    {
        $response = $this->get('/auth/social/google?'.http_build_query(['return_to' => $this->authorizeUrl()]));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => self::HOSTED_FAILURE]);
    }

    #[Test]
    public function it_refuses_a_hosted_callback_started_before_it_was_switched_off(): void
    {
        $user = User::factory()->create();
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'google', 'provider_id' => 'google-user', 'email' => $user->email]);
        config(['services.hosted_social_login' => true]);
        parse_str((string) parse_url((string) $this->get('/auth/social/google?'.http_build_query(['return_to' => $this->authorizeUrl()]))->headers->get('Location'), PHP_URL_QUERY), $query);
        config(['services.hosted_social_login' => false]);
        Socialite::shouldReceive('driver')->never();

        $response = $this->get('/auth/social/google/callback?'.http_build_query(['state' => $query['state'], 'code' => 'provider-code']));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors(['email' => self::HOSTED_FAILURE]);
        $this->assertGuest('web');
    }

    private function authorizeUrl(): string
    {
        return url('/oauth/authorize?'.http_build_query([
            'client_id' => 'client-123',
            'redirect_uri' => 'https://app.example.com/callback',
            'response_type' => 'code',
            'scope' => 'openid',
            'state' => 'state-123',
        ]));
    }
}
