<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\OrganizationBrandingResource\Pages\EditOrganizationBranding;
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
    public function the_user_table_sorts_by_mfa(): void
    {
        $with = User::factory()->create(['mfa_methods' => ['totp']]);
        $without = User::factory()->create(['mfa_methods' => null]);

        Livewire::test(ListUsers::class)->sortTable('mfa_enabled')->assertCanSeeTableRecords([$without, $with], inOrder: true);
        Livewire::test(ListUsers::class)->sortTable('mfa_enabled', 'desc')->assertCanSeeTableRecords([$with, $without], inOrder: true);
    }

    private function branding(): OrganizationBranding
    {
        return OrganizationBranding::firstOrCreate(['organization_id' => $this->createOrganization()->id]);
    }
}
