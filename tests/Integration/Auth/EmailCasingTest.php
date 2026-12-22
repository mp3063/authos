<?php

namespace Tests\Integration\Auth;

use App\Filament\Pages\Auth\Login;
use App\Filament\Resources\UserResource\Pages\CreateUser;
use App\Mail\OrganizationInvitation;
use App\Models\AccountLockout;
use App\Models\Application;
use App\Models\Invitation;
use App\Models\User;
use App\Services\Ldap\LdapUserMapper;
use Filament\Auth\Notifications\ResetPassword;
use Filament\Auth\Pages\PasswordReset\RequestPasswordReset;
use Filament\Facades\Filament;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Notification;
use Laravel\Passport\Passport;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class EmailCasingTest extends IntegrationTestCase
{
    private const PASSWORD = 'Wp3@fY7!hK9#mS5&';

    #[Test]
    public function it_signs_in_with_a_differently_cased_email_on_the_api(): void
    {
        $user = $this->alice();

        $this->postJson('/api/v1/auth/login', ['email' => ' Alice@Example.COM ', 'password' => self::PASSWORD])
            ->assertOk()
            ->assertJsonPath('user.id', $user->id);
    }

    #[Test]
    public function it_signs_in_with_a_differently_cased_email_on_the_hosted_login(): void
    {
        $user = $this->alice();

        $this->post('/login', ['email' => 'Alice@Example.COM', 'password' => self::PASSWORD])->assertSessionHasNoErrors();

        $this->assertAuthenticatedAs($user, 'web');
    }

    #[Test]
    public function it_signs_in_with_a_differently_cased_email_on_the_panel(): void
    {
        $owner = $this->createUser(['email' => 'alice@example.com', 'password' => Hash::make(self::PASSWORD)], 'Organization Owner', 'web');
        Filament::setCurrentPanel('admin');

        Livewire::test(Login::class)
            ->fillForm(['email' => 'Alice@Example.COM', 'password' => self::PASSWORD])
            ->call('authenticate')
            ->assertHasNoFormErrors();

        $this->assertAuthenticatedAs($owner, 'web');
    }

    #[Test]
    public function it_signs_in_with_a_differently_cased_username_in_the_password_grant(): void
    {
        $alice = $this->alice();
        $application = Application::factory()->create([
            'organization_id' => $alice->organization_id,
            'allowed_grant_types' => ['password', 'refresh_token'],
            'client_secret' => 'password-client-secret',
        ]);
        $alice->applications()->attach($application->id, ['granted_at' => now()]);

        $this->postJson('/oauth/token', [
            'grant_type' => 'password',
            'client_id' => $application->client_id,
            'client_secret' => 'password-client-secret',
            'username' => 'Alice@Example.COM',
            'password' => self::PASSWORD,
        ])->assertOk();
    }

    #[Test]
    public function it_applies_a_lockout_to_every_casing_of_the_email(): void
    {
        $user = $this->alice();
        AccountLockout::create([
            'user_id' => $user->id,
            'email' => $user->email,
            'ip_address' => '127.0.0.1',
            'lockout_type' => 'progressive',
            'attempt_count' => 5,
            'locked_at' => now(),
            'unlock_at' => now()->addMinutes(30),
            'reason' => 'Too many failed attempts',
        ]);

        $this->postJson('/api/v1/auth/login', ['email' => 'Alice@Example.COM', 'password' => self::PASSWORD])
            ->assertForbidden()
            ->assertJsonPath('error', 'account_locked');
    }

    #[Test]
    public function it_refuses_registration_with_a_case_variant_of_a_taken_email(): void
    {
        $this->alice();

        $this->postJson('/api/v1/auth/register', [
            'name' => 'Second Alice',
            'email' => 'Alice@Example.COM',
            'password' => self::PASSWORD,
            'password_confirmation' => self::PASSWORD,
            'terms_accepted' => true,
        ])->assertStatus(422)->assertJsonValidationErrors('email');
    }

    #[Test]
    public function it_stores_a_new_email_lowercased(): void
    {
        $this->assertSame('bob@example.com', User::factory()->create(['email' => ' Bob@Example.COM'])->fresh()->email);
    }

    #[Test]
    public function it_keeps_characters_that_only_fold_to_ascii_under_unicode_rules(): void
    {
        $kelvinSign = "\u{212A}";

        $this->assertSame($kelvinSign.'ate@example.com', User::factory()->create(['email' => $kelvinSign.'ate@Example.com'])->fresh()->email);
    }

    #[Test]
    public function it_refuses_a_case_variant_of_a_taken_email_in_the_panel(): void
    {
        $this->alice();
        $this->actingAs($this->createSuperAdmin());
        Filament::setCurrentPanel('admin');

        Livewire::test(CreateUser::class)
            ->fillForm(['name' => 'Second Alice', 'email' => 'Alice@Example.COM', 'password' => self::PASSWORD])
            ->call('create')
            ->assertHasFormErrors(['email' => 'unique']);
    }

    #[Test]
    public function it_sends_a_reset_link_for_a_differently_cased_email(): void
    {
        Notification::fake();
        $this->alice();

        $this->postJson('/api/v1/auth/password/email', ['email' => 'Alice@Example.COM'])->assertOk();

        $this->assertDatabaseHas('password_reset_tokens', ['email' => 'alice@example.com']);
    }

    #[Test]
    public function it_sends_a_panel_reset_link_for_a_differently_cased_email(): void
    {
        Notification::fake();
        $owner = $this->createUser(['email' => 'alice@example.com'], 'Organization Owner', 'web');
        Filament::setCurrentPanel('admin');

        Livewire::test(RequestPasswordReset::class)
            ->fillForm(['email' => 'Alice@Example.COM'])
            ->call('request');

        Notification::assertSentTo($owner, ResetPassword::class);
    }

    #[Test]
    public function it_matches_an_existing_user_regardless_of_directory_email_case(): void
    {
        $user = $this->alice();

        $mapped = app(LdapUserMapper::class)->map(['mail' => ['Alice@Example.COM'], 'displayname' => ['Alice']], $user->organization);

        $this->assertSame($user->id, $mapped->id);
    }

    #[Test]
    public function it_stores_invitations_lowercased_and_finds_the_pending_one_in_any_case(): void
    {
        Mail::fake();
        $owner = $this->createApiOrganizationOwner();
        Passport::actingAs($owner, ['*']);
        $url = "/api/v1/organizations/{$owner->organization_id}/invitations";

        $this->postJson($url, ['email' => 'New.Hire@Example.COM', 'role' => 'user'])->assertCreated();

        $this->assertSame('new.hire@example.com', Invitation::sole()->email);
        Mail::assertQueued(OrganizationInvitation::class, 'new.hire@example.com');
        $this->postJson($url, ['email' => 'NEW.hire@example.com', 'role' => 'user'])->assertStatus(422);
        $this->assertSame(1, Invitation::count());
    }

    private function alice(): User
    {
        return User::factory()->create(['email' => 'alice@example.com', 'password' => Hash::make(self::PASSWORD), 'email_verified_at' => now()]);
    }
}
