<?php

namespace Tests\Integration\Auth;

use App\Filament\Pages\Auth\Register;
use App\Models\Organization;
use App\Models\User;
use App\Models\UserConsent;
use Illuminate\Testing\TestResponse;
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
    public function an_inactive_organization_takes_no_registration_through_the_api(): void
    {
        $organization = Organization::factory()->create(['is_active' => false]);

        $this->registerThroughTheApi($organization)->assertForbidden()->assertJsonPath('error', 'registration_disabled');

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
    }

    #[Test]
    public function a_deleted_organization_is_unknown_to_registration(): void
    {
        $organization = Organization::factory()->create();
        $organization->delete();

        $this->registerThroughTheApi($organization)->assertUnprocessable()->assertJsonValidationErrors('organization_slug');

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function social_sign_up_joins_only_an_active_organization(bool $active): void
    {
        config(['services.google' => ['client_id' => 'id', 'client_secret' => 'secret', 'redirect' => url('/callback')]]);
        $organization = Organization::factory()->create(['is_active' => $active]);
        $this->signInThroughFakedSocialiteAs('google', 'google-1', self::EMAIL, ['email_verified' => true]);
        $state = $this->issueSocialState('google', $organization->slug);

        $this->getJson("/api/v1/auth/social/google/callback?state={$state}");

        $this->assertSame($active, User::where('email', self::EMAIL)->exists());
    }

    #[Test]
    public function a_member_registered_in_the_panel_gets_the_default_role_and_is_not_left_signed_in(): void
    {
        $organization = Organization::factory()->create();

        $this->registerInThePanel($organization)
            ->assertHasNoErrors()
            ->assertNotified('Your account has been created')
            ->assertRedirect(route('filament.admin.auth.login'));

        $member = User::where('email', self::EMAIL)->sole();
        $this->assertCount(1, $this->assignedRolesNamed($member, 'User'));
        $this->assertTrue($member->hasOrganizationPermission('users.read'));
        $this->assertFalse($member->hasOrganizationPermission('admin.access'));
        $this->assertGuest();
    }

    #[Test]
    public function an_organization_whose_default_role_opens_the_panel_lets_the_new_member_in(): void
    {
        $organization = Organization::factory()->create();
        $organization->roles()->where('name', 'User')->where('guard_name', 'api')->sole()
            ->givePermissionTo($organization->permissions()->where('name', 'admin.access')->where('guard_name', 'api')->sole());

        $this->registerInThePanel($organization)->assertHasNoErrors()->assertRedirect('/admin');

        $member = User::where('email', self::EMAIL)->sole();
        $this->assertAuthenticatedAs($member);
        $this->assertCount(1, $this->assignedRolesNamed($member, 'User'));
    }

    #[Test]
    public function panel_registration_without_the_terms_is_refused(): void
    {
        $this->registerInThePanel(Organization::factory()->create(), termsAccepted: false)
            ->assertHasFormErrors(['terms_accepted' => 'accepted']);

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
        $this->assertGuest();
    }

    #[Test]
    public function panel_registration_records_the_same_consent_as_the_api(): void
    {
        config(['compliance.terms_version' => 'v7']);
        $organization = Organization::factory()->create();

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
        $organization = Organization::factory()->create();
        UserConsent::creating(fn () => throw new RuntimeException('database gone'));

        try {
            $this->registerInThePanel($organization);
            $this->fail('The registration should have failed.');
        } catch (RuntimeException $exception) {
            $this->assertSame('database gone', $exception->getMessage());
        }

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
    }

    private function registerThroughTheApi(Organization $organization): TestResponse
    {
        return $this->postJson('/api/v1/auth/register', [
            'name' => 'New Member',
            'email' => self::EMAIL,
            'password' => 'Str0ng!Passw0rd#2026',
            'password_confirmation' => 'Str0ng!Passw0rd#2026',
            'organization_slug' => $organization->slug,
            'terms_accepted' => true,
        ]);
    }

    private function registerInThePanel(Organization $organization, bool $termsAccepted = true)
    {
        return Livewire::test(Register::class)->fillForm([
            'organization_id' => $organization->id,
            'name' => 'New Member',
            'email' => self::EMAIL,
            'password' => 'Str0ng!Passw0rd#2026',
            'passwordConfirmation' => 'Str0ng!Passw0rd#2026',
            'terms_accepted' => $termsAccepted,
        ])->call('register');
    }
}
