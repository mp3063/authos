<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\PermissionResource\Pages\ListPermissions;
use App\Models\Permission;
use Filament\Facades\Filament;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class PermissionCategoryFilterTest extends IntegrationTestCase
{
    #[Test]
    public function it_hides_unassigned_permissions_of_the_category(): void
    {
        $admin = $this->createSuperAdmin();
        $assigned = Permission::create(['name' => 'users.assigned', 'guard_name' => 'web']);
        $admin->roles->first()->givePermissionTo($assigned);
        $unassigned = Permission::create(['name' => 'users.unassigned', 'guard_name' => 'web']);
        $this->actingAs($admin);
        Filament::setCurrentPanel(Filament::getPanel('admin'));

        Livewire::test(ListPermissions::class)
            ->set('tableRecordsPerPage', 'all')
            ->filterTable('category', 'users')
            ->filterTable('has_roles')
            ->assertCanSeeTableRecords([$assigned])
            ->assertCanNotSeeTableRecords([$unassigned]);
    }
}
