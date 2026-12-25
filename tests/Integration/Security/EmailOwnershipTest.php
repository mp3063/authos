<?php

namespace Tests\Integration\Security;

use App\Filament\Pages\Auth\EditProfile;
use App\Filament\Pages\Auth\Register;
use App\Filament\Pages\Auth\ResetPassword;
use App\Models\Organization;
use App\Models\SocialAccount;
use App\Models\User;
use App\Notifications\PasswordResetNotification;
use App\Services\Auth\SocialIdentityResolver;
use Filament\Notifications\Notification as PanelNotification;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Testing\TestResponse;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class EmailOwnershipTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    private const string EMAIL = 'owner@example.com';

    private const string FIRST_PASSWORD = 'Str0ng!Passw0rd#2026';

    private const string OWN_PASSWORD = 'Brand-New-Passw0rd!7';

    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        Notification::fake();
        config(['services.google' => ['client_id' => 'id', 'client_secret' => 'secret', 'redirect' => url('/callback')]]);
        $this->organization = Organization::factory()->openToSignUp()->create(['slug' => 'alaska']);
        $this->signInThroughFakedSocialiteAs('google', 'google-owner', self::EMAIL, ['email_verified' => true]);
    }

    #[Test]
    public function an_account_registered_with_a_foreign_email_is_not_linked_to_its_owner_in_the_api(): void
    {
        $account = $this->registerWithTheForeignEmail();

        $this->googleInTheApi()
            ->assertStatus(409)
            ->assertExactJson(['error' => 'email_taken', 'message' => SocialIdentityResolver::EMAIL_TAKEN_MESSAGE]);

        $this->assertNotLinked($account);
    }

    #[Test]
    #[TestWith(['login'])]
    #[TestWith(['registration'])]
    public function an_account_registered_with_a_foreign_email_is_not_linked_to_its_owner_on_the_pages(string $page): void
    {
        $this->letTheDefaultRoleIntoThePanel();
        $account = $this->registerWithTheForeignEmail();

        $target = $page === 'login' ? $this->googleOnTheLoginPage() : $this->googleOnTheRegistrationPage();

        $this->get('/auth/social/google/callback?'.http_build_query(['state' => $this->stateIn($target)]))->assertRedirect('/admin/login');
        PanelNotification::assertNotified('An account with this email already exists.');
        $this->assertGuest();
        $this->assertNotLinked($account);
    }

    #[Test]
    public function the_owner_takes_the_account_over_by_resetting_the_password(): void
    {
        $account = $this->registerWithTheForeignEmail();

        $this->resetInTheApi($account)->assertOk();

        $this->assertNotNull($account->fresh()->email_verified_at);
        $this->app['auth']->forgetGuards();
        $this->postJson('/api/v1/auth/login', ['email' => self::EMAIL, 'password' => self::FIRST_PASSWORD])->assertUnauthorized();
        $this->googleInTheApi()->assertOk()->assertJsonPath('data.user.id', $account->id);
    }

    #[Test]
    public function an_account_that_is_linked_already_signs_in_without_a_confirmed_email(): void
    {
        $member = User::factory()->unverified()->create(['email' => self::EMAIL]);
        SocialAccount::create(['user_id' => $member->id, 'provider' => 'google', 'provider_id' => 'google-owner', 'email' => self::EMAIL]);

        $this->googleInTheApi()->assertOk()->assertJsonPath('data.user.id', $member->id);
    }

    #[Test]
    public function a_reset_in_the_panel_confirms_the_email(): void
    {
        $owner = $this->createUser(['email' => self::EMAIL, 'email_verified_at' => null], 'Organization Owner');

        Livewire::withQueryParams(['token' => Password::broker()->createToken($owner), 'email' => self::EMAIL])
            ->test(ResetPassword::class)
            ->fillForm(['password' => self::OWN_PASSWORD, 'passwordConfirmation' => self::OWN_PASSWORD])
            ->call('resetPassword')
            ->assertHasNoErrors();

        $this->assertTrue(Hash::check(self::OWN_PASSWORD, $owner->fresh()->password));
        $this->assertNotNull($owner->fresh()->email_verified_at);
    }

    #[Test]
    public function a_reset_keeps_the_date_of_an_email_confirmed_earlier(): void
    {
        $member = User::factory()->create(['email' => self::EMAIL, 'email_verified_at' => '2025-01-02 03:04:05']);

        $this->resetInTheApi($member)->assertOk();

        $this->assertSame('2025-01-02 03:04:05', $member->fresh()->email_verified_at->toDateTimeString());
    }

    #[Test]
    public function a_reset_gives_no_token_to_a_deactivated_account(): void
    {
        $member = User::factory()->create(['email' => self::EMAIL, 'is_active' => false]);

        $this->resetInTheApi($member)->assertForbidden()->assertJsonPath('error', 'account_inactive')->assertJsonMissingPath('token');

        $this->assertSame(0, $member->tokens()->count());
    }

    #[Test]
    #[TestWith(['profile page'])]
    #[TestWith(['profile'])]
    #[TestWith(['administrator'])]
    public function an_account_that_changes_to_a_foreign_email_is_not_linked_to_its_owner(string $way): void
    {
        $member = $this->createUser(['email' => 'attacker@example.com', 'password' => Hash::make(self::FIRST_PASSWORD), 'organization_id' => $this->organization->id], 'Organization Owner');

        match ($way) {
            'profile page' => $this->changeEmailOnTheProfilePage($member),
            'profile' => $this->actingAs($member, 'api')->putJson('/api/v1/profile', ['email' => self::EMAIL])->assertOk(),
            'administrator' => $this->actingAsApiUserWithToken($this->createSuperAdmin())->putJson("/api/v1/users/{$member->id}", ['email' => self::EMAIL])->assertOk(),
        };
        $this->app['auth']->forgetGuards();

        $this->assertSame(self::EMAIL, $member->fresh()->email);
        $this->googleInTheApi()->assertStatus(409);
        $this->assertNotLinked($member);
    }

    #[Test]
    public function an_email_saved_again_in_another_case_stays_confirmed(): void
    {
        $member = User::factory()->create(['email' => self::EMAIL]);

        $member->update(['email' => 'Owner@Example.com']);

        $this->assertNotNull($member->fresh()->email_verified_at);
    }

    #[Test]
    public function a_reset_that_confirms_the_email_disconnects_the_providers_of_whoever_had_the_account(): void
    {
        $account = User::factory()->unverified()->create(['email' => self::EMAIL, 'provider' => 'google', 'provider_id' => 'google-attacker']);
        SocialAccount::create(['user_id' => $account->id, 'provider' => 'google', 'provider_id' => 'google-attacker', 'email' => 'attacker@example.com']);
        SocialAccount::create(['user_id' => $account->id, 'provider' => 'github', 'provider_id' => 'github-attacker', 'email' => 'attacker@example.com']);

        $this->resetInTheApi($account)->assertOk();

        $this->assertDatabaseCount('social_accounts', 0);
        $this->assertNull($account->fresh()->provider_id);
        $this->googleInTheApi()->assertOk()->assertJsonPath('data.user.id', $account->id);
    }

    #[Test]
    public function an_email_stays_unconfirmed_when_a_provider_cannot_be_disconnected(): void
    {
        $account = User::factory()->unverified()->create(['email' => self::EMAIL, 'provider' => 'google', 'provider_id' => 'google-attacker']);
        User::updating(fn (User $user) => $user->isDirty('provider') ? throw new RuntimeException('database gone') : null);

        $this->resetInTheApi($account)->assertServerError();

        $this->assertNull($account->fresh()->email_verified_at);
    }

    #[Test]
    public function a_reset_keeps_the_providers_of_an_account_confirmed_earlier(): void
    {
        $member = User::factory()->create(['email' => self::EMAIL]);
        SocialAccount::create(['user_id' => $member->id, 'provider' => 'google', 'provider_id' => 'google-owner', 'email' => self::EMAIL]);

        $this->resetInTheApi($member)->assertOk();

        $this->assertDatabaseCount('social_accounts', 1);
    }

    #[Test]
    public function an_email_changed_during_the_reset_is_not_confirmed(): void
    {
        $account = User::factory()->unverified()->create(['email' => 'attacker@example.com']);
        User::updated(function (User $user): void {
            if ($user->wasChanged('password')) {
                DB::table('users')->where('id', $user->id)->update(['email' => self::EMAIL]);
            }
        });

        $this->resetInTheApi($account);

        $this->assertSame(self::EMAIL, $account->fresh()->email);
        $this->assertNull($account->fresh()->email_verified_at);
    }

    #[Test]
    public function an_email_change_that_began_before_the_confirmation_leaves_nothing_confirmed(): void
    {
        $member = User::factory()->unverified()->create(['email' => 'attacker@example.com']);
        DB::table('users')->where('id', $member->id)->update(['email_verified_at' => now()]);

        $this->actingAs($member, 'api')->putJson('/api/v1/profile', ['email' => self::EMAIL])->assertOk();

        $this->assertNotLinked($member);
    }

    private function changeEmailOnTheProfilePage(User $member): void
    {
        $this->actingAs($member);

        Livewire::test(EditProfile::class)
            ->fillForm(['email' => self::EMAIL, 'currentPassword' => self::FIRST_PASSWORD])
            ->call('save')
            ->assertHasNoFormErrors();
    }

    private function registerWithTheForeignEmail(): User
    {
        $this->postJson('/api/v1/auth/register', [
            'name' => 'Somebody Else',
            'email' => self::EMAIL,
            'password' => self::FIRST_PASSWORD,
            'password_confirmation' => self::FIRST_PASSWORD,
            'organization_slug' => 'alaska',
            'terms_accepted' => true,
        ])->assertCreated();
        $this->app['auth']->forgetGuards();

        return User::where('email', self::EMAIL)->sole();
    }

    private function letTheDefaultRoleIntoThePanel(): void
    {
        foreach ($this->organization->roles()->with('permissions')->where('name', 'User')->get() as $role) {
            $role->givePermissionTo($this->organization->permissions()->where('name', 'admin.access')->where('guard_name', $role->guard_name)->sole());
        }
    }

    private function resetInTheApi(User $user): TestResponse
    {
        $this->postJson('/api/v1/auth/password/email', ['email' => $user->email])->assertOk();

        return $this->postJson('/api/v1/auth/password/reset', [
            'email' => $user->email,
            'token' => Notification::sent($user, PasswordResetNotification::class)->sole()->token,
            'password' => self::OWN_PASSWORD,
            'password_confirmation' => self::OWN_PASSWORD,
        ]);
    }

    private function googleInTheApi(): TestResponse
    {
        return $this->getJson('/api/v1/auth/social/google/callback?state='.$this->issueSocialState('google'));
    }

    private function googleOnTheLoginPage(): string
    {
        return (string) $this->get('/auth/social/google')->assertRedirect()->headers->get('Location');
    }

    private function googleOnTheRegistrationPage(): string
    {
        $this->app->rebinding('request', fn (Application $app, Request $request) => $request->setLaravelSession($app['session.store']));

        return Livewire::withQueryParams(['organization' => 'alaska'])->test(Register::class)
            ->set('data.terms_accepted', true)
            ->call('signUpWith', 'google')
            ->effects['redirect'];
    }

    private function stateIn(string $target): string
    {
        parse_str((string) parse_url($target, PHP_URL_QUERY), $query);

        return $query['state'];
    }

    private function assertNotLinked(User $account): void
    {
        $this->assertDatabaseCount('social_accounts', 0);
        $this->assertNull($account->fresh()->provider_id);
        $this->assertNull($account->fresh()->email_verified_at);
    }
}
