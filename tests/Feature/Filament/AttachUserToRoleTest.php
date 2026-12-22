<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\RoleResource\Pages\EditRole;
use App\Filament\Resources\RoleResource\RelationManagers\UsersRelationManager;
use App\Models\Role;
use App\Models\User;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class AttachUserToRoleTest extends IntegrationTestCase
{
    #[Test]
    public function a_user_attached_on_the_role_page_gets_the_permissions_of_the_role(): void
    {
        $organization = $this->createOrganization();
        $user = User::factory()->create(['organization_id' => $organization->id]);
        $role = Role::where('organization_id', $organization->id)->where('guard_name', 'web')->where('name', 'Organization Admin')->sole();
        $this->actingAs($this->createSuperAdmin());

        Livewire::test(UsersRelationManager::class, ['ownerRecord' => $role, 'pageClass' => EditRole::class])
            ->callTableAction('attach', data: ['recordId' => $user->id])
            ->assertHasNoTableActionErrors();

        $this->assertDatabaseHas('model_has_roles', ['model_id' => $user->id, 'role_id' => $role->id, 'organization_id' => $organization->id]);
        $this->assertTrue($user->fresh()->hasOrganizationPermission('users.read'));
    }

    #[Test]
    public function a_user_of_another_organization_cannot_be_attached(): void
    {
        $organization = $this->createOrganization();
        $stranger = User::factory()->create(['organization_id' => $this->createOrganization()->id]);
        $role = Role::where('organization_id', $organization->id)->where('guard_name', 'web')->where('name', 'Organization Admin')->sole();
        $this->actingAs($this->createSuperAdmin());

        Livewire::test(UsersRelationManager::class, ['ownerRecord' => $role, 'pageClass' => EditRole::class])
            ->callTableAction('attach', data: ['recordId' => $stranger->id])
            ->assertHasTableActionErrors(['recordId']);

        $this->assertDatabaseMissing('model_has_roles', ['model_id' => $stranger->id]);
    }
}
