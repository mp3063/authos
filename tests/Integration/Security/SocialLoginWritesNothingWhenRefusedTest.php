<?php

namespace Tests\Integration\Security;

use App\Models\Organization;
use App\Models\SocialAccount;
use App\Models\User;
use Filament\Notifications\Notification;
use Illuminate\Support\Facades\Config;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class SocialLoginWritesNothingWhenRefusedTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    protected function setUp(): void
    {
        parent::setUp();

        Config::set('services.google', ['client_id' => 'google-client', 'client_secret' => 'secret', 'redirect' => 'http://localhost/callback']);
        Config::set('services.github', ['client_id' => 'github-client', 'client_secret' => 'secret', 'redirect' => 'http://localhost/callback']);
    }

    #[Test]
    public function it_does_not_link_a_provider_to_an_mfa_account_found_by_email_on_the_api_path(): void
    {
        $user = User::factory()->withMfa()->forOrganization(Organization::factory()->create())->create();
        $this->signInThroughFakedSocialiteAs('github', 'github-attacker', $user->email);

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$this->issueSocialState('github'));

        $response->assertStatus(202)
            ->assertJsonPath('mfa_required', true)
            ->assertJsonStructure(['challenge_token']);
        $this->assertDatabaseMissing('social_accounts', ['provider' => 'github']);
        $this->assertNull($user->fresh()->provider_id);
    }

    #[Test]
    public function it_writes_nothing_when_refusing_an_email_match_the_provider_did_not_verify(): void
    {
        Config::set('services.facebook', ['client_id' => 'facebook-client', 'client_secret' => 'secret', 'redirect' => 'http://localhost/callback']);
        $user = User::factory()->withMfa()->forOrganization(Organization::factory()->create())->create();
        $usersBefore = User::count();
        $this->signInThroughFakedSocialiteAs('facebook', 'facebook-attacker', $user->email);

        $response = $this->getJson('/api/v1/auth/social/facebook/callback?state='.$this->issueSocialState('facebook'));

        $response->assertStatus(409)
            ->assertJsonPath('error', 'email_taken')
            ->assertJsonMissingPath('challenge_token');
        $this->assertSame($usersBefore, User::count());
        $this->assertDatabaseCount('social_accounts', 0);
        $this->assertDatabaseCount('oauth_access_tokens', 0);
        $this->assertNull($user->fresh()->provider_id);
    }

    #[Test]
    public function it_writes_nothing_for_a_deactivated_user_matched_by_a_verified_email(): void
    {
        $user = User::factory()->forOrganization(Organization::factory()->create())->create(['is_active' => false]);
        $this->signInThroughFakedSocialiteAs('google', 'google-verified', $user->email, ['email_verified' => true]);

        $response = $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google'));

        $response->assertForbidden()->assertJsonPath('error', 'account_inactive');
        $this->assertDatabaseCount('social_accounts', 0);
        $this->assertNull($user->fresh()->provider_id);
        $this->assertDatabaseCount('oauth_access_tokens', 0);
    }

    #[Test]
    public function it_still_signs_in_an_mfa_user_through_an_existing_link(): void
    {
        $user = User::factory()->withMfa()->forOrganization(Organization::factory()->create())->create([
            'provider' => 'github',
            'provider_id' => 'github-linked',
        ]);
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'github', 'provider_id' => 'github-linked', 'email' => $user->email]);
        $this->signInThroughFakedSocialiteAs('github', 'github-linked', $user->email);

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$this->issueSocialState('github'));

        $response->assertStatus(202)
            ->assertJsonPath('mfa_required', true)
            ->assertJsonStructure(['challenge_token'])
            ->assertJsonMissingPath('data.access_token');
        $this->assertSame(0, $user->tokens()->count());
    }

    #[Test]
    public function it_refuses_an_unlinked_email_match_for_a_member_who_must_set_up_mfa(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = User::factory()->forOrganization($organization)->create();
        $this->signInThroughFakedSocialiteAs('github', 'github-attacker', $user->email);

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$this->issueSocialState('github'));

        $response->assertForbidden()
            ->assertJsonPath('success', false)
            ->assertJsonPath('error', 'mfa_setup_requires_password')
            ->assertJsonMissingPath('setup_token');
        $this->assertDatabaseMissing('oauth_access_tokens', ['user_id' => $user->id]);
        $this->assertDatabaseMissing('social_accounts', ['provider' => 'github']);
        $this->assertNull($user->fresh()->provider_id);
    }

    #[Test]
    public function it_still_issues_a_setup_token_to_a_linked_member_who_must_set_up_mfa(): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        $user = User::factory()->forOrganization($organization)->create([
            'provider' => 'github',
            'provider_id' => 'github-linked',
        ]);
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'github', 'provider_id' => 'github-linked', 'email' => $user->email]);
        $this->signInThroughFakedSocialiteAs('github', 'github-linked', $user->email);

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$this->issueSocialState('github'));

        $response->assertForbidden()
            ->assertJsonPath('error', 'mfa_setup_required')
            ->assertJsonStructure(['setup_token', 'token_type', 'expires_in']);
        $this->assertSame([['mfa.setup']], $user->tokens()->pluck('scopes')->all());
    }

    #[Test]
    #[TestWith(['myspace'])]
    #[TestWith(['github'])]
    public function a_provider_that_is_not_available_is_refused_with_a_notice(string $provider): void
    {
        Config::set('services.github.client_id', null);

        foreach (["/auth/social/{$provider}", "/auth/social/{$provider}/callback?state=".$this->issueSocialState($provider)] as $url) {
            $this->get($url)->assertRedirect('/admin/login');
            Notification::assertNotified('This sign-in provider is not available.');
        }
    }

    #[Test]
    public function it_does_not_create_a_user_when_the_web_path_refuses_an_unknown_email(): void
    {
        Organization::factory()->create(['is_active' => true]);
        $usersBefore = User::count();
        $this->signInThroughFakedSocialiteAs('google', 'google-stranger', 'stranger@example.com');

        $response = $this->get('/auth/social/google/callback?state='.$this->issueSocialState('google'));

        $response->assertRedirect('/admin/login');
        Notification::assertNotified('You have no access to this panel.');
        $this->assertGuest();
        $this->assertSame($usersBefore, User::count());
        $this->assertDatabaseMissing('users', ['email' => 'stranger@example.com']);
        $this->assertDatabaseMissing('social_accounts', ['provider_id' => 'google-stranger']);
    }

    #[Test]
    public function it_does_not_link_a_provider_when_the_web_path_refuses_a_user_without_panel_access(): void
    {
        $user = User::factory()->forOrganization(Organization::factory()->create())->create();
        $this->signInThroughFakedSocialiteAs('google', 'google-member', $user->email, ['email_verified' => true]);

        $response = $this->get('/auth/social/google/callback?state='.$this->issueSocialState('google'));

        $response->assertRedirect('/admin/login');
        Notification::assertNotified('You have no access to this panel.');
        $this->assertGuest();
        $this->assertDatabaseMissing('social_accounts', ['user_id' => $user->id]);
        $this->assertNull($user->fresh()->provider_id);
    }

    #[Test]
    public function it_signs_up_a_new_api_social_user_without_an_organization_when_no_slug_is_given(): void
    {
        Organization::factory()->create(['is_active' => true]);
        $this->signInThroughFakedSocialiteAs('github', 'github-newcomer', 'newcomer@example.com');

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$this->issueSocialState('github', termsAccepted: true));

        $response->assertOk()->assertJsonPath('data.user.organization', null);
        $this->assertNull(User::where('email', 'newcomer@example.com')->sole()->organization_id);
    }

    #[Test]
    public function it_refuses_an_api_social_sign_up_into_an_organization_that_disallows_registration(): void
    {
        $organization = Organization::factory()->create(['settings' => ['allow_registration' => false]]);
        $usersBefore = User::count();
        $this->signInThroughFakedSocialiteAs('github', 'github-closed', 'closed@example.com');

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$this->issueSocialState('github', $organization->slug, true));

        $response->assertUnprocessable()->assertJsonPath('success', false)->assertJsonMissingPath('data.access_token');
        $this->assertSame($usersBefore, User::count());
        $this->assertDatabaseMissing('social_accounts', ['provider_id' => 'github-closed']);
    }
}
