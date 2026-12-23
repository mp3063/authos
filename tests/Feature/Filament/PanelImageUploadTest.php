<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\OrganizationBrandingResource\Pages\EditOrganizationBranding;
use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Filament\Resources\UserResource\Pages\EditUser;
use App\Filament\Resources\UserResource\Pages\ListUsers;
use App\Models\OrganizationBranding;
use App\Models\User;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Storage;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class PanelImageUploadTest extends IntegrationTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        Storage::fake('public');
        $this->actingAs($this->createSuperAdmin());
    }

    #[Test]
    public function an_avatar_is_stored_where_the_api_links_to(): void
    {
        $user = User::factory()->create(['avatar' => null]);

        Livewire::test(EditUser::class, ['record' => $user->getRouteKey()])
            ->fillForm(['avatar' => UploadedFile::fake()->image('me.png')])
            ->call('save')
            ->assertHasNoFormErrors();

        Storage::disk('public')->assertExists((string) $user->fresh()->avatar);
    }

    #[Test]
    public function saving_a_user_keeps_the_avatar_of_their_social_login(): void
    {
        $user = User::factory()->create(['avatar' => 'https://lh3.example.com/me.png']);

        Livewire::test(EditUser::class, ['record' => $user->getRouteKey()])
            ->fillForm(['name' => 'Renamed'])
            ->call('save')
            ->assertHasNoFormErrors();

        $this->assertSame(['Renamed', 'https://lh3.example.com/me.png'], [$user->fresh()->name, $user->fresh()->avatar]);
    }

    #[Test]
    public function a_replaced_image_is_deleted(): void
    {
        Storage::disk('public')->put('avatars/old.png', 'old');
        Storage::disk('public')->put('branding/logos/old.png', 'old');
        $user = User::factory()->create(['avatar' => 'avatars/old.png']);
        $branding = $this->branding();
        $branding->update(['logo_path' => 'branding/logos/old.png']);

        Livewire::test(EditUser::class, ['record' => $user->getRouteKey()])->fillForm(['name' => 'Renamed'])->call('save')->assertHasNoFormErrors();
        Storage::disk('public')->assertExists('avatars/old.png');

        Livewire::test(EditUser::class, ['record' => $user->getRouteKey()])->set('data.avatar', [])->fillForm(['avatar' => UploadedFile::fake()->image('new.png')])->call('save')->assertHasNoFormErrors();
        Livewire::test(EditOrganizationBranding::class, ['record' => $branding->getRouteKey()])->set('data.logo_path', [])->fillForm(['logo_path' => UploadedFile::fake()->image('new.png')])->call('save')->assertHasNoFormErrors();

        Storage::disk('public')->assertMissing(['avatars/old.png', 'branding/logos/old.png']);
        Storage::disk('public')->assertExists([(string) $user->fresh()->avatar, (string) $branding->fresh()->logo_path]);
    }

    #[Test]
    public function a_client_cannot_point_an_avatar_at_another_file(): void
    {
        Storage::disk('public')->put('branding/logos/foreign.png', 'logo');
        $user = User::factory()->create(['avatar' => null]);

        Livewire::test(EditUser::class, ['record' => $user->getRouteKey()])
            ->set('data.avatar', ['x' => 'branding/logos/foreign.png'])
            ->call('save');

        $this->assertNull($user->fresh()->avatar);
    }

    #[Test]
    #[DataProvider('brandingImages')]
    public function a_branding_image_is_stored_where_the_login_page_links_to(string $field): void
    {
        $branding = $this->branding();

        Livewire::test(EditOrganizationBranding::class, ['record' => $branding->getRouteKey()])
            ->fillForm([$field => UploadedFile::fake()->image('image.png')])
            ->call('save')
            ->assertHasNoFormErrors();

        Storage::disk('public')->assertExists((string) $branding->fresh()->{$field});
    }

    #[Test]
    #[DataProvider('brandingImages')]
    public function it_refuses_an_svg_because_public_files_can_carry_scripts(string $field): void
    {
        $svg = UploadedFile::fake()->createWithContent('image.svg', '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');

        Livewire::test(EditOrganizationBranding::class, ['record' => $this->branding()->getRouteKey()])
            ->fillForm([$field => $svg])
            ->call('save')
            ->assertHasFormErrors([$field]);
        Livewire::test(EditUser::class, ['record' => User::factory()->create()->getRouteKey()])
            ->fillForm(['avatar' => $svg])
            ->call('save')
            ->assertHasFormErrors(['avatar']);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function brandingImages(): array
    {
        return ['logo' => ['logo_path'], 'background' => ['login_background_path']];
    }

    #[Test]
    public function the_organization_form_has_no_branding_fields_that_are_not_saved(): void
    {
        $fields = Livewire::test(EditOrganization::class, ['record' => $this->createOrganization()->getRouteKey()])->instance()->form->getFlatFields(withHidden: true);

        $this->assertSame([], array_filter(array_keys($fields), fn (string $name): bool => str_starts_with($name, 'branding')));
    }

    #[Test]
    public function the_user_table_sorts_by_mfa(): void
    {
        $with = User::factory()->create(['mfa_methods' => ['totp']]);
        $without = User::factory()->create(['mfa_methods' => null]);

        Livewire::test(ListUsers::class)->sortTable('mfa_enabled')->assertCanSeeTableRecords([$without, $with], inOrder: true);
        Livewire::test(ListUsers::class)->sortTable('mfa_enabled', 'desc')->assertCanSeeTableRecords([$with, $without], inOrder: true);
    }

    #[Test]
    public function saving_a_user_without_mfa_does_not_store_an_empty_list(): void
    {
        $user = User::factory()->create(['mfa_methods' => null]);

        Livewire::test(EditUser::class, ['record' => $user->getRouteKey()])->fillForm(['name' => 'Renamed'])->call('save')->assertHasNoFormErrors();

        $this->assertSame('Renamed', $user->fresh()->name);
        $this->assertDatabaseHas('users', ['id' => $user->id, 'mfa_methods' => null]);
    }

    private function branding(): OrganizationBranding
    {
        return OrganizationBranding::firstOrCreate(['organization_id' => $this->createOrganization()->id]);
    }
}
