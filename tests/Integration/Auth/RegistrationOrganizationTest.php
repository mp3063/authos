<?php

namespace Tests\Integration\Auth;

use App\Filament\Pages\Auth\Login;
use App\Filament\Pages\Auth\Register;
use App\Filament\Resources\OrganizationResource\Pages\CreateOrganization;
use App\Models\Organization;
use App\Models\User;
use App\Models\UserConsent;
use App\Services\Auth\EmailConfirmation;
use Illuminate\Testing\TestResponse;
use Livewire\Features\SupportLockedProperties\CannotUpdateLockedPropertyException;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class RegistrationOrganizationTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    private const string EMAIL = 'new-member@example.com';

    #[Test]
    public function every_organization_that_takes_nobody_gives_the_api_the_same_answer(): void
    {
        $strict = ['password_policy' => ['min_length' => 20]];
        $deleted = Organization::factory()->openToSignUp()->create(['slug' => 'deleted']);
        $deleted->delete();
        Organization::factory()->openToSignUp()->create(['slug' => 'inactive', 'is_active' => false]);
        Organization::factory()->create(['slug' => 'closed', 'settings' => $strict]);

        $answers = collect(['deleted', 'inactive', 'closed', 'unknown'])->flatMap(fn (string $slug): array => [
            $this->postJson('/api/v1/auth/register', [...$this->apiPayload(), 'organization_slug' => $slug])->assertForbidden()->json(),
            $this->postJson('/api/v1/auth/register', ['organization_slug' => $slug, 'password' => 'short'])->assertForbidden()->json(),
        ]);

        $this->assertCount(1, $answers->unique());
        $this->assertSame('registration_disabled', $answers->first()['error']);
        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function social_sign_up_joins_only_an_active_organization(bool $active): void
    {
        config(['services.google' => ['client_id' => 'id', 'client_secret' => 'secret', 'redirect' => url('/callback')]]);
        $organization = Organization::factory()->openToSignUp()->create(['is_active' => $active]);
        $this->signInThroughFakedSocialiteAs('google', 'google-1', self::EMAIL, ['email_verified' => true]);
        $state = $this->issueSocialState('google', $organization->slug, true);

        $this->getJson("/api/v1/auth/social/google/callback?state={$state}");

        $this->assertSame($active, User::where('email', self::EMAIL)->exists());
    }

    #[Test]
    public function a_member_registered_in_the_panel_gets_the_default_role_and_is_not_left_signed_in(): void
    {
        $organization = Organization::factory()->openToSignUp()->create();

        $this->registerInThePanel($organization)
            ->assertHasNoErrors()
            ->assertNotified('Confirm your email')
            ->assertRedirect(route('filament.admin.auth.login'));

        $member = User::where('email', self::EMAIL)->sole();
        $this->assertCount(1, $this->assignedRolesNamed($member, 'User'));
        $this->assertTrue($member->hasOrganizationPermission('applications.read'));
        $this->assertFalse($member->hasOrganizationPermission('users.read'));
        $this->assertFalse($member->hasOrganizationPermission('admin.access'));
        $this->assertGuest();
    }

    #[Test]
    public function an_organization_whose_default_role_opens_the_panel_lets_the_new_member_in_after_the_confirmation(): void
    {
        $organization = Organization::factory()->openToSignUp()->create();
        $organization->roles()->where('name', 'User')->sole()
            ->givePermissionTo($organization->permissions()->where('name', 'admin.access')->sole());

        $this->registerInThePanel($organization)->assertHasNoErrors()->assertRedirect(route('filament.admin.auth.login'));
        $this->assertGuest();
        $member = User::where('email', self::EMAIL)->sole();
        $this->post(EmailConfirmation::link($member), ['password' => 'Str0ng!Passw0rd#2026']);
        Livewire::test(Login::class)->fillForm(['email' => self::EMAIL, 'password' => 'Str0ng!Passw0rd#2026'])->call('authenticate')->assertHasNoErrors();

        $this->assertAuthenticatedAs($member);
        $this->assertCount(1, $this->assignedRolesNamed($member, 'User'));
    }

    #[Test]
    public function panel_registration_without_the_terms_is_refused(): void
    {
        $this->registerInThePanel(Organization::factory()->openToSignUp()->create(), termsAccepted: false)
            ->assertHasFormErrors(['terms_accepted' => 'accepted']);

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
        $this->assertGuest();
    }

    #[Test]
    public function panel_registration_records_the_same_consent_as_the_api(): void
    {
        config(['compliance.terms_version' => 'v7']);
        $organization = Organization::factory()->openToSignUp()->create();

        $this->registerInThePanel($organization)->assertHasNoErrors();

        $consent = UserConsent::sole();
        $this->assertSame(
            [User::where('email', self::EMAIL)->sole()->id, $organization->id, UserConsent::TYPE_TERMS, 'v7', '127.0.0.1'],
            [$consent->user_id, $consent->organization_id, $consent->consent_type, $consent->terms_version, $consent->ip_address],
        );
    }

    #[Test]
    public function panel_registration_keeps_no_account_when_the_consent_cannot_be_stored(): void
    {
        $organization = Organization::factory()->openToSignUp()->create();
        UserConsent::creating(fn () => throw new RuntimeException('database gone'));

        try {
            $this->registerInThePanel($organization);
            $this->fail('The registration should have failed.');
        } catch (RuntimeException $exception) {
            $this->assertSame('database gone', $exception->getMessage());
        }

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
    }

    #[Test]
    public function the_registration_page_names_no_organization_without_a_link(): void
    {
        config(['services.google' => ['client_id' => 'id', 'client_secret' => 'secret', 'redirect' => url('/callback')]]);
        $this->useRealSocialAuthService();
        Organization::factory()->openToSignUp()->create(['name' => 'Alaska Airways']);

        $this->get('/admin/register')
            ->assertOk()
            ->assertSee('You need an invitation to join')
            ->assertDontSee('Alaska Airways')
            ->assertDontSee('I accept the terms of service')
            ->assertDontSee('Sign up with');
    }

    #[Test]
    #[TestWith(['closed'])]
    #[TestWith(['inactive'])]
    #[TestWith(['deleted'])]
    #[TestWith(['unknown'])]
    #[TestWith(['list'])]
    public function a_link_that_opens_nothing_gives_the_same_page_as_no_link(string $case): void
    {
        $organization = Organization::factory()->openToSignUp()->create(['name' => 'Alaska Airways', 'slug' => 'alaska']);
        match ($case) {
            'closed' => $organization->update(['settings' => ['allow_registration' => false]]),
            'inactive' => $organization->update(['is_active' => false]),
            'deleted' => $organization->delete(),
            default => null,
        };
        $query = match ($case) {
            'unknown' => 'organization=nobody',
            'list' => 'organization[]=alaska',
            default => 'organization=alaska',
        };

        $this->get("/admin/register?{$query}")
            ->assertOk()
            ->assertSee('You need an invitation to join')
            ->assertDontSee('Alaska')
            ->assertDontSee('I accept the terms of service');
    }

    #[Test]
    public function an_open_link_says_whom_the_account_joins(): void
    {
        $organization = Organization::factory()->openToSignUp()->create(['name' => 'Alaska Airways']);
        $other = Organization::factory()->openToSignUp()->create(['name' => 'Beta Works']);

        $this->get("/admin/register?organization={$organization->slug}")
            ->assertOk()
            ->assertSee('Join Alaska Airways')
            ->assertDontSee('Beta Works')
            ->assertDontSee('You need an invitation to join');

        $this->registerInThePanel($organization, extra: ['organization_id' => $other->id])->assertHasNoErrors();

        $member = User::where('email', self::EMAIL)->sole();
        $this->assertSame($organization->id, $member->organization_id);
        $this->assertNull($member->email_verified_at);
    }

    #[Test]
    public function the_organization_of_the_link_cannot_be_changed_from_the_browser(): void
    {
        $organization = Organization::factory()->openToSignUp()->create();
        $other = Organization::factory()->openToSignUp()->create();

        $this->expectException(CannotUpdateLockedPropertyException::class);

        Livewire::withQueryParams(['organization' => $organization->slug])->test(Register::class)->set('organization', $other->slug);
    }

    #[Test]
    public function an_organization_that_closes_while_the_form_is_open_takes_nobody(): void
    {
        $organization = Organization::factory()->openToSignUp()->create();
        $page = Livewire::withQueryParams(['organization' => $organization->slug])->test(Register::class)->fillForm($this->formData());
        $organization->update(['settings' => ['allow_registration' => false]]);

        $page->call('register')->assertSee('You need an invitation to join');

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
        $this->assertGuest();
    }

    #[Test]
    public function an_organization_that_never_opened_sign_up_takes_no_registration_through_the_api(): void
    {
        $organization = Organization::factory()->create(['settings' => []]);

        $this->registerThroughTheApi($organization)->assertForbidden()->assertJsonPath('error', 'registration_disabled');

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
    }

    #[Test]
    public function a_new_organization_is_closed_until_it_opens_sign_up(): void
    {
        $this->actingAsApiUserWithToken($this->createSuperAdmin())
            ->postJson('/api/v1/organizations', ['name' => 'Fresh', 'slug' => 'fresh'])
            ->assertCreated();
        $this->assertFalse(Organization::where('slug', 'fresh')->sole()->allowsRegistration());
    }

    #[Test]
    public function a_new_organization_from_the_panel_is_closed_until_it_opens_sign_up(): void
    {
        $this->actingAs($this->createSuperAdmin());

        Livewire::test(CreateOrganization::class)->fillForm(['name' => 'Panel Made', 'slug' => 'panel-made'])->call('create')->assertHasNoFormErrors();
        $this->assertFalse(Organization::where('slug', 'panel-made')->sole()->allowsRegistration());
    }

    #[Test]
    public function the_panel_shows_the_sign_up_link_only_while_sign_up_is_open(): void
    {
        $organization = Organization::factory()->openToSignUp()->create(['slug' => 'alaska']);
        $this->actingAs($this->createUser(['organization_id' => $organization->id], 'Organization Owner'));

        $this->get("/admin/organizations/{$organization->id}")->assertOk()->assertSee('/admin/register?organization=alaska');

        $organization->update(['settings' => ['allow_registration' => false]]);

        $this->get("/admin/organizations/{$organization->id}")->assertOk()->assertDontSee('/admin/register?organization=alaska');
    }

    #[Test]
    public function organizations_from_before_become_invitation_only(): void
    {
        $open = Organization::factory()->openToSignUp()->create();
        $untouched = Organization::factory()->create(['settings' => ['session_timeout' => 900]]);
        $migration = require database_path('migrations/2026_12_24_090000_close_open_registration.php');

        $migration->up();

        $this->assertFalse($open->fresh()->allowsRegistration());
        $this->assertSame(3600, $open->fresh()->settings['session_timeout']);
        $this->assertSame(['session_timeout' => 900], $untouched->fresh()->settings);
    }

    private function registerThroughTheApi(Organization $organization): TestResponse
    {
        return $this->postJson('/api/v1/auth/register', [...$this->apiPayload(), 'organization_slug' => $organization->slug]);
    }

    /**
     * @return array<string, mixed>
     */
    private function apiPayload(): array
    {
        return [
            'name' => 'New Member',
            'email' => self::EMAIL,
            'password' => 'Str0ng!Passw0rd#2026',
            'password_confirmation' => 'Str0ng!Passw0rd#2026',
            'terms_accepted' => true,
        ];
    }

    /**
     * @param  array<string, mixed>  $extra
     */
    private function registerInThePanel(Organization $organization, bool $termsAccepted = true, array $extra = [])
    {
        return Livewire::withQueryParams(['organization' => $organization->slug])
            ->test(Register::class)
            ->fillForm([...$this->formData(), 'terms_accepted' => $termsAccepted, ...$extra])
            ->call('register');
    }

    /**
     * @return array<string, mixed>
     */
    private function formData(): array
    {
        return [
            'name' => 'New Member',
            'email' => self::EMAIL,
            'password' => 'Str0ng!Passw0rd#2026',
            'passwordConfirmation' => 'Str0ng!Passw0rd#2026',
            'terms_accepted' => true,
        ];
    }
}
