<?php

namespace Tests\Integration\Auth;

use App\Filament\Pages\Auth\Register;
use App\Models\Invitation;
use App\Models\Organization;
use App\Models\Role;
use App\Models\SocialAccount;
use App\Models\User;
use App\Models\UserConsent;
use App\Services\UserRoleService;
use Filament\Notifications\Notification;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Testing\TestResponse;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class SocialSignUpTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    private const string EMAIL = 'newcomer@example.com';

    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        config(['services.google' => ['client_id' => 'id', 'client_secret' => 'secret', 'redirect' => url('/callback')]]);
        $this->organization = Organization::factory()->openToSignUp()->create(['slug' => 'alaska']);
        $this->signInThroughFakedSocialiteAs('google', 'google-1', self::EMAIL, ['email_verified' => true]);
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function the_button_on_the_registration_page_creates_the_account(bool $invited): void
    {
        $query = $invited ? ['invitation' => $this->invite('User Manager')->token] : ['organization' => 'alaska'];

        $this->returnToThePanel($this->clickSignUp($query))->assertRedirect('/admin/login');

        $this->assertMember($invited ? 'User Manager' : 'User');
        $this->assertGuest();
        Notification::assertNotified('Your account has been created');
    }

    #[Test]
    public function an_invited_admin_is_signed_in_to_the_panel(): void
    {
        $this->returnToThePanel($this->clickSignUp(['invitation' => $this->invite('Organization Admin')->token]))->assertRedirect('/admin');

        $this->assertAuthenticatedAs($this->assertMember('Organization Admin'));
    }

    #[Test]
    #[TestWith(['/api/v1/auth/social/google/callback', '/auth/social/google/callback', true])]
    #[TestWith(['/api/v1/auth/social/google/callback', '/api/v1/auth/social/google/callback', false])]
    #[TestWith(['/auth/social/google/callback', '/auth/social/google/callback', true])]
    #[TestWith(['/auth/social/google/callback', '/api/v1/auth/social/google/callback', false])]
    public function the_page_and_the_api_come_back_to_their_own_address(string $configured, string $callback, bool $onThePage): void
    {
        config(['services.google.redirect' => "https://id.example.com{$configured}"]);

        $onThePage
            ? $this->returnToThePanel($this->clickSignUp(['organization' => 'alaska']))->assertRedirect('/admin/login')
            : $this->returnToTheApi($this->startAtTheApi(['organization' => 'alaska', 'terms_accepted' => '1']))->assertOk();

        $this->assertMember('User');
        $this->assertSame(array_fill(0, 2, "https://id.example.com{$callback}"), $this->socialiteRedirectUrls);
    }

    #[Test]
    public function an_address_of_another_application_stays_as_configured(): void
    {
        config(['services.google.redirect' => 'https://spa.example.com/signed-in']);

        $this->startAtTheApi(['organization' => 'alaska']);

        $this->assertSame(['https://spa.example.com/signed-in'], $this->socialiteRedirectUrls);
    }

    #[Test]
    #[TestWith(['octocat', 'octocat'])]
    #[TestWith([null, 'newcomer'])]
    public function a_provider_that_sends_no_name_still_creates_the_account(?string $login, string $name): void
    {
        $this->signInThroughFakedSocialiteAs('google', 'google-1', self::EMAIL, ['email_verified' => true, 'name' => null, 'login' => $login]);

        $this->returnToThePanel($this->clickSignUp(['organization' => 'alaska']))->assertRedirect('/admin/login');
        $this->assertSame($name, $this->assertMember('User')->name);

        User::where('email', self::EMAIL)->update(['name' => 'Own Name']);
        $this->returnToTheApi($this->startAtTheApi([]))->assertOk()->assertJsonPath('data.user.name', 'Own Name');
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function the_api_creates_the_account(bool $invited): void
    {
        $query = $invited ? ['invitation_token' => $this->invite('User Manager')->token] : ['organization' => 'alaska'];

        $this->returnToTheApi($this->startAtTheApi([...$query, 'terms_accepted' => '1']))
            ->assertOk()
            ->assertJsonPath('data.user.organization.slug', 'alaska');

        $this->assertMember($invited ? 'User Manager' : 'User');
    }

    #[Test]
    public function the_button_asks_for_the_terms_first(): void
    {
        Livewire::withQueryParams(['organization' => 'alaska'])->test(Register::class)
            ->call('signUpWith', 'google')
            ->assertHasErrors('data.terms_accepted')
            ->assertNoRedirect();
    }

    #[Test]
    #[TestWith([['organization' => 'alaska']])]
    #[TestWith([['organization' => 'alaska', 'terms_accepted' => '0']])]
    #[TestWith([[]])]
    public function nobody_new_joins_through_the_api_without_the_terms(array $query): void
    {
        $this->returnToTheApi($this->startAtTheApi($query))
            ->assertUnprocessable()
            ->assertJsonPath('success', false)
            ->assertJsonPath('error', 'terms_required');

        $this->assertNobodyJoined();
    }

    #[Test]
    public function what_the_callback_adds_does_not_count(): void
    {
        $this->returnToTheApi($this->startAtTheApi([]), ['terms_accepted' => '1', 'organization' => 'alaska'])->assertUnprocessable()->assertJsonPath('error', 'terms_required');
        $this->assertNobodyJoined();

        $this->returnToTheApi($this->startAtTheApi(['terms_accepted' => '1']), ['organization' => 'alaska'])->assertOk();
        $this->assertNull(User::where('email', self::EMAIL)->sole()->organization_id);
    }

    #[Test]
    #[TestWith(['somebody-else@example.com', true])]
    #[TestWith([self::EMAIL, false])]
    public function an_invitation_needs_its_own_email_confirmed_by_the_provider(string $email, bool $verified): void
    {
        $this->signInThroughFakedSocialiteAs('google', 'google-1', $email, ['email_verified' => $verified]);
        $invitation = $this->invite('User');
        $error = $verified ? 'invitation_email_mismatch' : 'invitation_email_unconfirmed';

        $this->returnToTheApi($this->startAtTheApi(['invitation_token' => $invitation->token, 'terms_accepted' => '1']))->assertUnprocessable()->assertJsonPath('error', $error);
        $this->returnToThePanel($this->clickSignUp(['invitation' => $invitation->token]))
            ->assertRedirect(route('filament.admin.auth.register', ['invitation' => $invitation->token]));

        $this->assertNobodyJoined();
        $this->assertGuest();
        $this->assertSame('pending', $invitation->fresh()->status);
    }

    #[Test]
    public function an_organization_that_closes_meanwhile_takes_nobody(): void
    {
        $api = $this->startAtTheApi(['organization' => 'alaska', 'terms_accepted' => '1']);
        $unknown = $this->startAtTheApi(['organization' => 'nobody', 'terms_accepted' => '1']);
        $panel = $this->clickSignUp(['organization' => 'alaska']);
        $this->organization->update(['settings' => ['allow_registration' => false]]);

        $this->returnToThePanel($panel)->assertRedirect(route('filament.admin.auth.register', ['organization' => 'alaska']));
        $closed = $this->returnToTheApi($api)->assertUnprocessable()->assertJsonPath('error', 'registration_disabled');
        $this->assertSame($closed->json(), $this->returnToTheApi($unknown)->assertUnprocessable()->json());

        $this->assertNobodyJoined();
    }

    #[Test]
    #[TestWith([''])]
    #[TestWith(['?organization=alaska&terms_accepted=1'])]
    public function the_button_on_the_login_page_creates_nobody(string $query): void
    {
        $target = (string) $this->get("/auth/social/google{$query}")->assertRedirect()->headers->get('Location');

        $this->returnToThePanel($target)->assertRedirect('/admin/login');
        Notification::assertNotified('You have no access to this panel.');

        $this->assertNobodyJoined();
    }

    #[Test]
    public function an_account_that_exists_is_signed_in_and_stays_as_it_is(): void
    {
        $owner = $this->createUser(['email' => self::EMAIL], 'Organization Owner');
        $roles = app(UserRoleService::class)->assignedRoleIds($owner)->all();

        $this->returnToThePanel($this->clickSignUp(['organization' => 'alaska']))->assertRedirect('/admin');

        $this->assertAuthenticatedAs($owner);
        $this->assertSame($owner->organization_id, $owner->fresh()->organization_id);
        $this->assertSame($roles, app(UserRoleService::class)->assignedRoleIds($owner)->all());
        $this->assertDatabaseCount('user_consents', 0);
    }

    #[Test]
    public function an_account_that_exists_needs_no_terms_in_the_api(): void
    {
        $member = $this->createUser(['email' => self::EMAIL], 'User');

        $this->returnToTheApi($this->startAtTheApi([]))->assertOk()->assertJsonPath('data.user.id', $member->id);
    }

    #[Test]
    #[TestWith([SocialAccount::class])]
    #[TestWith([UserConsent::class])]
    public function a_sign_up_that_breaks_off_leaves_nothing(string $model): void
    {
        $invitation = $this->invite('User');
        $model::creating(fn () => throw new RuntimeException('database gone'));

        $this->returnToThePanel($this->clickSignUp(['invitation' => $invitation->token]))->assertRedirect('/admin/login');
        Notification::assertNotified('We could not sign you in with that provider. Please try again.');
        $this->returnToTheApi($this->startAtTheApi(['invitation_token' => $invitation->token, 'terms_accepted' => '1']))->assertStatus(400);

        $this->assertNobodyJoined();
        $this->assertSame('pending', $invitation->fresh()->status);
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function only_providers_that_confirm_an_email_are_offered(bool $invited): void
    {
        foreach (['facebook', 'twitter', 'linkedin', 'github'] as $provider) {
            $this->configure($provider);
        }

        $this->get('/admin/register?'.($invited ? 'invitation='.$this->invite('User')->token : 'organization=alaska'))
            ->assertSee('Sign up with Google')
            ->assertSee('Sign up with LinkedIn')
            ->assertSee('Sign up with GitHub')
            ->assertDontSee('Sign up with Facebook')
            ->assertDontSee('Sign up with Twitter');
    }

    #[Test]
    #[TestWith(['facebook'])]
    #[TestWith(['twitter'])]
    public function a_provider_that_does_not_confirm_the_email_creates_nobody(string $provider): void
    {
        $this->configure($provider);
        $this->signInThroughFakedSocialiteAs($provider, "{$provider}-1", self::EMAIL);

        Livewire::withQueryParams(['organization' => 'alaska'])->test(Register::class)
            ->set('data.terms_accepted', true)
            ->call('signUpWith', $provider)
            ->assertNoRedirect();
        $state = $this->issueSocialState($provider, 'alaska', true);
        $this->get("/auth/social/{$provider}/callback?state={$state}")->assertRedirect(route('filament.admin.auth.register', ['organization' => 'alaska']));

        foreach (['alaska', null] as $slug) {
            $this->getJson("/api/v1/auth/social/{$provider}/callback?state=".$this->issueSocialState($provider, $slug, true))
                ->assertUnprocessable()
                ->assertJsonPath('error', 'email_unconfirmed');
        }

        $this->assertNobodyJoined();
        $this->assertGuest();
    }

    #[Test]
    public function google_creates_nobody_for_an_email_it_has_not_confirmed(): void
    {
        $this->signInThroughFakedSocialiteAs('google', 'google-1', self::EMAIL, ['email_verified' => false]);

        $this->returnToThePanel($this->clickSignUp(['organization' => 'alaska']))->assertRedirect(route('filament.admin.auth.register', ['organization' => 'alaska']));
        $this->returnToTheApi($this->startAtTheApi(['organization' => 'alaska', 'terms_accepted' => '1']))->assertUnprocessable()->assertJsonPath('error', 'email_unconfirmed');

        $this->assertNobodyJoined();
    }

    private function configure(string $provider): void
    {
        config(["services.{$provider}" => ['client_id' => 'id', 'client_secret' => 'secret', 'redirect' => url('/callback')]]);
    }

    private function invite(string $role): Invitation
    {
        return Invitation::factory()->create([
            'organization_id' => $this->organization->id,
            'inviter_id' => $this->createUser(['organization_id' => $this->organization->id], 'Organization Admin')->id,
            'email' => self::EMAIL,
            'role' => $role,
        ]);
    }

    /**
     * @param  array<string, string>  $query
     */
    private function clickSignUp(array $query): string
    {
        $this->app->rebinding('request', fn (Application $app, Request $request) => $request->setLaravelSession($app['session.store']));

        return Livewire::withQueryParams($query)->test(Register::class)
            ->set('data.terms_accepted', true)
            ->call('signUpWith', 'google')
            ->effects['redirect'];
    }

    private function returnToThePanel(string $target): TestResponse
    {
        return $this->get('/auth/social/google/callback?'.http_build_query(['state' => $this->stateIn($target)]));
    }

    /**
     * @param  array<string, string>  $query
     */
    private function startAtTheApi(array $query): string
    {
        return $this->getJson('/api/v1/auth/social/google?'.http_build_query($query))->assertOk()->json('data.redirect_url');
    }

    /**
     * @param  array<string, string>  $added
     */
    private function returnToTheApi(string $target, array $added = []): TestResponse
    {
        return $this->getJson('/api/v1/auth/social/google/callback?'.http_build_query(['state' => $this->stateIn($target), ...$added]));
    }

    private function stateIn(string $target): string
    {
        parse_str((string) parse_url($target, PHP_URL_QUERY), $query);

        return $query['state'];
    }

    private function assertMember(string $role): User
    {
        $member = User::where('email', self::EMAIL)->sole();
        $this->assertSame($this->organization->id, $member->organization_id);
        $this->assertNotNull($member->email_verified_at);
        $this->assertSame([$role], Role::whereKey(app(UserRoleService::class)->assignedRoleIds($member))->pluck('name')->all());
        $this->assertDatabaseHas('social_accounts', ['user_id' => $member->id, 'provider' => 'google', 'provider_id' => 'google-1']);
        $this->assertDatabaseHas('user_consents', ['user_id' => $member->id, 'organization_id' => $this->organization->id, 'consent_type' => UserConsent::TYPE_TERMS]);
        $this->assertSame(0, Invitation::pending()->count());

        return $member;
    }

    private function assertNobodyJoined(): void
    {
        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
        $this->assertDatabaseMissing('users', ['email' => 'somebody-else@example.com']);
        $this->assertDatabaseCount('social_accounts', 0);
        $this->assertDatabaseCount('user_consents', 0);
    }
}
