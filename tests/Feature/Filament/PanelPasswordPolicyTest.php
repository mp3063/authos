<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\UserResource\Pages\CreateUser;
use App\Filament\Resources\UserResource\Pages\EditUser;
use App\Models\Organization;
use App\Models\User;
use Filament\Facades\Filament;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Livewire\Features\SupportTesting\Testable;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class PanelPasswordPolicyTest extends IntegrationTestCase
{
    private const string CURRENT = 'Current-Pw-2026!';

    private const string WEAK = 'password123';

    private const string TEN = 'Short-Pw1!';

    private const string SIXTEEN = 'Long-Enough-Pw1!';

    /**
     * @return array<string, array{string}>
     */
    public static function pages(): array
    {
        return [
            'register' => ['register'],
            'reset' => ['reset'],
            'profile' => ['profile'],
            'create user' => ['createUserInThePanel'],
            'edit user' => ['editUser'],
        ];
    }

    #[Test]
    #[DataProvider('pages')]
    public function the_policy_of_the_organization_applies(string $page): void
    {
        $organization = Organization::factory()->create(['settings' => ['allow_registration' => true, 'password_policy' => ['min_length' => 14, 'max_length' => 20]]]);

        $this->{$page}($organization, self::TEN)->assertHasFormErrors(['password']);
        $this->{$page}($organization, str_repeat(self::TEN, 3))->assertHasFormErrors(['password']);
        $this->assertFalse($this->isInUse($organization, self::TEN));
        $this->{$page}($organization, self::SIXTEEN)->assertHasNoErrors();
        $this->assertTrue($this->isInUse($organization, self::SIXTEEN));
    }

    #[Test]
    #[DataProvider('pages')]
    public function no_policy_goes_below_the_rule_of_the_app(string $page): void
    {
        $organization = Organization::factory()->create(['settings' => ['allow_registration' => true, 'password_policy' => ['min_length' => 6, 'require_symbols' => false]]]);

        $this->{$page}($organization, self::WEAK)->assertHasFormErrors(['password']);
        $this->assertFalse($this->isInUse($organization, self::WEAK));
        $this->{$page}($organization, self::TEN)->assertHasNoErrors();
        $this->assertTrue($this->isInUse($organization, self::TEN));
    }

    #[Test]
    public function an_edit_without_a_new_password_keeps_the_old_one(): void
    {
        $user = $this->createUser(['password' => Hash::make(self::CURRENT)]);
        $user->organization->update(['settings' => ['password_policy' => ['min_length' => 30]]]);
        $this->actingAs($this->createSuperAdmin(), 'web');

        Livewire::test(EditUser::class, ['record' => $user->getRouteKey()])->fillForm(['name' => 'Renamed'])->call('save')->assertHasNoErrors();

        $this->assertSame('Renamed', $user->fresh()->name);
        $this->assertTrue(Hash::check(self::CURRENT, $user->fresh()->password));
    }

    private function isInUse(Organization $organization, string $password): bool
    {
        return $organization->organizationUsers()->get()->contains(fn (User $user): bool => Hash::check($password, $user->password));
    }

    private function register(Organization $organization, string $password): Testable
    {
        auth('web')->logout();
        Cache::flush();

        return Livewire::withQueryParams(['organization' => $organization->slug])->test(Filament::getPanel('admin')->getRegistrationRouteAction())->fillForm([
            'name' => 'New Member',
            'email' => fake()->unique()->safeEmail(),
            'password' => $password,
            'passwordConfirmation' => $password,
            'terms_accepted' => true,
        ])->call('register');
    }

    private function reset(Organization $organization, string $password): Testable
    {
        $user = $this->createUser(['organization_id' => $organization->id], 'Organization Owner', 'web');
        Cache::flush();

        return Livewire::withQueryParams(['token' => Password::broker()->createToken($user), 'email' => $user->email])
            ->test(Filament::getPanel('admin')->getResetPasswordRouteAction())
            ->fillForm(['password' => $password, 'passwordConfirmation' => $password])
            ->call('resetPassword');
    }

    private function profile(Organization $organization, string $password): Testable
    {
        $this->actingAs($this->createUser(['organization_id' => $organization->id, 'password' => Hash::make(self::CURRENT)], 'Organization Owner', 'web'), 'web');

        return Livewire::test(Filament::getPanel('admin')->getProfilePage())
            ->fillForm(['password' => $password, 'passwordConfirmation' => $password, 'currentPassword' => self::CURRENT])
            ->call('save');
    }

    private function createUserInThePanel(Organization $organization, string $password): Testable
    {
        $this->actingAs($this->createSuperAdmin(), 'web');

        return Livewire::test(CreateUser::class)
            ->fillForm(['name' => 'Created', 'email' => fake()->unique()->safeEmail(), 'organization_id' => $organization->id, 'password' => $password])
            ->call('create');
    }

    private function editUser(Organization $organization, string $password): Testable
    {
        $user = $this->createUser(['organization_id' => $organization->id]);
        $this->actingAs($this->createSuperAdmin(), 'web');

        return Livewire::test(EditUser::class, ['record' => $user->getRouteKey()])->fillForm(['password' => $password])->call('save');
    }
}
