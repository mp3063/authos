<?php

namespace Tests\Feature\Filament;

use App\Filament\Pages\Auth\Register;
use App\Models\CustomRole;
use App\Models\Organization;
use App\Models\User;
use App\Services\Auth\SocialResolution;
use App\Services\SocialAuthService;
use Filament\Notifications\Notification;
use Laravel\Socialite\Two\User as SocialiteTwoUser;
use Livewire\Livewire;
use Mockery;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Spatie\Permission\PermissionRegistrar;
use Tests\Integration\FakesSocialiteUsers;
use Tests\Integration\IntegrationTestCase;

class PanelAccessTest extends IntegrationTestCase
{
    use FakesSocialiteUsers;

    #[Test]
    public function it_lets_an_organization_owner_open_the_panel_on_a_fresh_request(): void
    {
        $owner = $this->createUser([], 'Organization Owner');
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        $owner->unsetRelation('roles')->unsetRelation('permissions');

        $this->actingAs($owner)->get('/admin')->assertOk();
    }

    #[Test]
    public function it_denies_a_regular_user_the_panel_with_403(): void
    {
        $user = $this->createUser([], 'User');
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        $user->unsetRelation('roles')->unsetRelation('permissions');

        $this->actingAs($user)->get('/admin')->assertForbidden();
    }

    #[Test]
    public function it_lets_a_custom_role_with_admin_access_open_the_panel(): void
    {
        $user = $this->createUser([], 'User');
        CustomRole::factory()->forOrganization($user->organization)
            ->create(['permissions' => ['admin.access']])
            ->assignToUser($user);
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        $user->unsetRelation('roles')->unsetRelation('permissions');

        $this->actingAs($user)->get('/admin')->assertOk();
    }

    #[Test]
    #[TestWith([false, false])]
    #[TestWith(['false', false])]
    #[TestWith(['0', false])]
    #[TestWith([0, false])]
    #[TestWith([true, true])]
    public function the_register_page_takes_members_only_for_an_organization_that_allows_it(mixed $setting, bool $allowed): void
    {
        $organization = Organization::factory()->create(['settings' => ['allow_registration' => $setting]]);

        $page = Livewire::withQueryParams(['organization' => $organization->slug])->test(Register::class)->set('data', [
            'name' => 'New Member',
            'email' => 'new-member@example.com',
            'password' => 'Str0ng!Passw0rd#2026',
            'passwordConfirmation' => 'Str0ng!Passw0rd#2026',
            'terms_accepted' => true,
        ])->call('register');

        $allowed ? $page->assertHasNoErrors() : $page->assertSee('You need an invitation to join');
        $this->assertSame($allowed, User::where('email', 'new-member@example.com')->exists());
    }

    #[Test]
    public function it_admits_panel_users_through_social_login_by_permission(): void
    {
        $owner = $this->createUser([], 'Organization Owner');
        $member = $this->createUser([], 'User');
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        $socialAuth = Mockery::mock(SocialAuthService::class);
        $socialAuth->shouldReceive('isProviderSupported')->andReturnTrue();
        $socialAuth->shouldReceive('isProviderEnabled')->andReturnTrue();
        $socialUser = new SocialiteTwoUser;
        $socialAuth->shouldReceive('findPanelUser')->andReturn(
            [new SocialResolution($owner->fresh(), true, true, false), $socialUser],
            [new SocialResolution($member->fresh(), true, true, false), $socialUser],
        );
        $socialAuth->shouldReceive('connectProvider')->once();
        $socialAuth->shouldReceive('logAuthentication');
        $this->app->instance(SocialAuthService::class, $socialAuth);

        $this->get('/auth/social/google/callback?state='.$this->issueSocialState('google'))->assertRedirect('/admin');
        $this->assertAuthenticatedAs($owner);

        auth()->logout();
        $this->get('/auth/social/google/callback?state='.$this->issueSocialState('google'))->assertRedirect('/admin/login');
        Notification::assertNotified('You have no access to this panel.');
        $this->assertGuest();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function rolesWithoutPanelAccess(): array
    {
        return [
            'Organization Member' => ['Organization Member'],
            'Application Manager' => ['Application Manager'],
            'User Manager' => ['User Manager'],
            'Auditor' => ['Auditor'],
        ];
    }

    #[Test]
    #[DataProvider('rolesWithoutPanelAccess')]
    public function it_denies_roles_without_admin_access_the_panel(string $role): void
    {
        $user = $this->createUser([], $role);
        app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        $user->unsetRelation('roles')->unsetRelation('permissions');

        $this->actingAs($user)->get('/admin')->assertForbidden();
    }
}
