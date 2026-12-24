<?php

namespace Tests\Integration\Auth;

use App\Models\SocialAccount;
use App\Models\User;
use App\Notifications\SocialAccountLinkedNotification;
use App\Services\Auth\SocialIdentityResolver;
use Filament\Notifications\Notification;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification as NotificationFacade;
use Illuminate\Testing\TestResponse;
use Laravel\Socialite\Two\User as SocialiteUser;
use PHPUnit\Framework\Attributes\Test;
use Spatie\Permission\PermissionRegistrar;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class SocialAccountLinkingTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    protected function setUp(): void
    {
        parent::setUp();

        foreach (['google', 'github', 'facebook'] as $provider) {
            Config::set("services.{$provider}", ['client_id' => "{$provider}-client", 'client_secret' => 'secret', 'redirect' => 'http://localhost/callback']);
        }
    }

    #[Test]
    public function it_signs_in_a_user_linked_only_through_social_accounts(): void
    {
        $user = User::factory()->create(['provider' => null, 'provider_id' => null]);
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'facebook', 'provider_id' => 'facebook-migrated', 'email' => $user->email]);
        $this->signInThroughFakedSocialiteAs('facebook', 'facebook-migrated', $user->email);

        $response = $this->getJson('/api/v1/auth/social/facebook/callback?state='.$this->issueSocialState('facebook'));

        $response->assertOk()
            ->assertJsonPath('data.user.id', $user->id)
            ->assertJsonStructure(['data' => ['access_token']]);
        $this->assertSame(1, SocialAccount::where('user_id', $user->id)->count());
    }

    #[Test]
    public function it_cannot_sign_in_with_a_provider_after_api_unlink(): void
    {
        $user = User::factory()->create(['provider' => 'facebook', 'provider_id' => 'facebook-linked']);
        SocialAccount::create(['user_id' => $user->id, 'provider' => 'facebook', 'provider_id' => 'facebook-linked', 'email' => $user->email]);

        $this->actingAs($user, 'api')->deleteJson('/api/v1/auth/social/unlink')->assertOk();
        $this->app['auth']->forgetGuards();

        $this->assertDatabaseMissing('social_accounts', ['user_id' => $user->id, 'provider' => 'facebook']);
        $this->assertNull($user->fresh()->provider_id);
        $this->assertNull(app(SocialIdentityResolver::class)->linkedUser('facebook', (new SocialiteUser)->map(['id' => 'facebook-linked'])));
    }

    #[Test]
    public function it_links_a_google_account_whose_email_google_verified(): void
    {
        $user = User::factory()->create();
        $this->signInThroughFakedSocialiteAs('google', 'google-verified', $user->email, ['email_verified' => true]);

        $response = $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google'));

        $response->assertOk()
            ->assertJsonPath('data.user.id', $user->id)
            ->assertJsonStructure(['data' => ['access_token']]);
        $this->assertDatabaseHas('social_accounts', ['user_id' => $user->id, 'provider' => 'google', 'provider_id' => 'google-verified']);
    }

    #[Test]
    public function it_refuses_a_google_account_whose_email_is_unverified(): void
    {
        $user = User::factory()->create();
        $usersBefore = User::count();
        $this->signInThroughFakedSocialiteAs('google', 'google-unverified', $user->email, ['email_verified' => false]);

        $response = $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google'));

        $this->assertEmailTakenRefusal($response, $user, $usersBefore);
    }

    #[Test]
    public function it_refuses_an_email_match_from_facebook(): void
    {
        $user = User::factory()->create();
        $usersBefore = User::count();
        $this->signInThroughFakedSocialiteAs('facebook', 'facebook-attacker', $user->email);

        $response = $this->getJson('/api/v1/auth/social/facebook/callback?state='.$this->issueSocialState('facebook'));

        $this->assertEmailTakenRefusal($response, $user, $usersBefore);
    }

    #[Test]
    public function it_links_a_github_account_by_its_verified_primary_email(): void
    {
        $user = User::factory()->create();
        $this->signInThroughFakedSocialiteAs('github', 'github-verified', $user->email);

        $response = $this->getJson('/api/v1/auth/social/github/callback?state='.$this->issueSocialState('github'));

        $response->assertOk()
            ->assertJsonPath('data.user.id', $user->id)
            ->assertJsonStructure(['data' => ['access_token']]);
        $this->assertDatabaseHas('social_accounts', ['user_id' => $user->id, 'provider' => 'github', 'provider_id' => 'github-verified']);
    }

    #[Test]
    public function it_refuses_an_unverified_email_match_on_the_panel(): void
    {
        $owner = $this->createUser([], 'Organization Owner', 'web');
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        $this->signInThroughFakedSocialiteAs('google', 'google-attacker', $owner->email, ['email_verified' => false]);

        $response = $this->get('/auth/social/google/callback?state='.$this->issueSocialState('google'));

        $response->assertRedirect('/admin/login');
        Notification::assertNotified('An account with this email already exists.');
        $this->assertGuest();
        $this->assertDatabaseCount('social_accounts', 0);
        $this->assertNull($owner->fresh()->provider_id);
    }

    #[Test]
    public function it_creates_a_user_without_a_verified_email_from_facebook(): void
    {
        $this->signInThroughFakedSocialiteAs('facebook', 'facebook-newcomer', 'newcomer@example.com');

        $this->getJson('/api/v1/auth/social/facebook/callback?state='.$this->issueSocialState('facebook', termsAccepted: true))->assertOk();

        $this->assertNull(User::where('email', 'newcomer@example.com')->sole()->email_verified_at);
    }

    #[Test]
    public function it_marks_a_google_created_user_verified(): void
    {
        $this->signInThroughFakedSocialiteAs('google', 'google-newcomer', 'newcomer@example.com', ['email_verified' => true]);

        $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google', termsAccepted: true))->assertOk();

        $this->assertNotNull(User::where('email', 'newcomer@example.com')->sole()->email_verified_at);
    }

    #[Test]
    public function it_refuses_an_unverified_provider_email_that_differs_only_in_case(): void
    {
        $user = User::factory()->create(['email' => 'Alice@Example.com']);
        $usersBefore = User::count();
        $this->signInThroughFakedSocialiteAs('facebook', 'facebook-case', 'alice@example.com');

        $response = $this->getJson('/api/v1/auth/social/facebook/callback?state='.$this->issueSocialState('facebook'));

        $this->assertEmailTakenRefusal($response, $user, $usersBefore);
    }

    #[Test]
    public function it_links_a_verified_google_email_that_differs_only_in_case(): void
    {
        $user = User::factory()->create(['email' => 'Alice@Example.com']);
        $usersBefore = User::count();
        $this->signInThroughFakedSocialiteAs('google', 'google-case', 'alice@example.com', ['email_verified' => true]);

        $response = $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google'));

        $response->assertOk()->assertJsonPath('data.user.id', $user->id);
        $this->assertDatabaseHas('social_accounts', ['user_id' => $user->id, 'provider' => 'google', 'provider_id' => 'google-case']);
        $this->assertSame($usersBefore, User::count());
    }

    #[Test]
    public function it_never_links_when_two_accounts_differ_only_in_case(): void
    {
        $user = User::factory()->create(['email' => 'alice@example.com']);
        DB::table('users')->where('id', User::factory()->create()->id)->update(['email' => 'Alice@example.com']);
        $usersBefore = User::count();
        $this->signInThroughFakedSocialiteAs('google', 'google-ambiguous', 'ALICE@example.com', ['email_verified' => true]);

        $response = $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google'));

        $this->assertEmailTakenRefusal($response, $user, $usersBefore);
    }

    #[Test]
    public function it_links_a_verified_non_ascii_email_only_on_an_exact_match(): void
    {
        $user = User::factory()->create(['email' => 'MÜLLER@example.com']);
        $this->signInThroughFakedSocialiteAs('google', 'google-umlaut', 'MÜLLER@example.com', ['email_verified' => true]);

        $response = $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google'));

        $response->assertOk()->assertJsonPath('data.user.id', $user->id);
    }

    private function assertEmailTakenRefusal(TestResponse $response, User $user, int $usersBefore): void
    {
        $response->assertStatus(409)
            ->assertExactJson(['error' => 'email_taken', 'message' => SocialIdentityResolver::EMAIL_TAKEN_MESSAGE]);
        $this->assertDatabaseCount('social_accounts', 0);
        $this->assertSame(0, $user->tokens()->count());
        $this->assertNull($user->fresh()->provider_id);
        $this->assertSame($usersBefore, User::count());
    }

    #[Test]
    public function it_refuses_social_sign_up_for_the_email_of_a_deleted_user_with_the_inactive_response(): void
    {
        User::factory()->create(['email' => 'gone@example.com'])->delete();
        $usersBefore = User::withTrashed()->count();

        foreach (['google' => ['email_verified' => true], 'facebook' => []] as $provider => $raw) {
            $this->signInThroughFakedSocialiteAs($provider, "{$provider}-gone", 'Gone@example.com', $raw);

            $this->getJson("/api/v1/auth/social/{$provider}/callback?state=".$this->issueSocialState($provider))
                ->assertForbidden()
                ->assertJsonPath('error', 'account_inactive');
        }

        $this->assertSame($usersBefore, User::withTrashed()->count());
        $this->assertDatabaseCount('social_accounts', 0);
    }

    #[Test]
    public function it_notifies_when_sign_in_links_an_existing_account_but_not_on_later_sign_ins(): void
    {
        NotificationFacade::fake();
        $user = User::factory()->create(['email' => 'alice@example.com']);
        $signIn = function (): void {
            $this->signInThroughFakedSocialiteAs('google', 'google-alice', 'alice@example.com', ['email_verified' => true]);
            $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google'))->assertOk();
        };

        $signIn();
        $signIn();

        NotificationFacade::assertSentToTimes($user, SocialAccountLinkedNotification::class, 1);
    }
}
