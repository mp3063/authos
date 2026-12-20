<?php

namespace Tests\Integration\Auth;

use App\Services\Auth\SocialIdentityResolver;
use Illuminate\Support\Facades\Config;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\Two\LinkedInOpenIdProvider;
use Laravel\Socialite\Two\User as SocialiteUser;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class LinkedInSignInTest extends IntegrationTestCase
{
    #[Test]
    public function linkedin_uses_the_openid_driver(): void
    {
        Config::set('services.linkedin', ['client_id' => 'linkedin-client', 'client_secret' => 'secret', 'redirect' => 'http://localhost/auth/social/linkedin/callback']);

        $this->assertInstanceOf(LinkedInOpenIdProvider::class, Socialite::driver('linkedin'));
    }

    #[Test]
    public function linkedin_email_verified_claim_is_honoured(): void
    {
        $resolver = app(SocialIdentityResolver::class);

        $this->assertTrue($resolver->providerVouchesForEmail('linkedin', $this->linkedInUser(['email_verified' => true])));
        $this->assertFalse($resolver->providerVouchesForEmail('linkedin', $this->linkedInUser(['email_verified' => false])));
        $this->assertFalse($resolver->providerVouchesForEmail('linkedin', $this->linkedInUser([])));
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function linkedInUser(array $claims): SocialiteUser
    {
        return (new SocialiteUser)->setRaw(['sub' => 'linkedin-1', ...$claims])->map(['id' => 'linkedin-1', 'email' => 'member@example.com']);
    }
}
