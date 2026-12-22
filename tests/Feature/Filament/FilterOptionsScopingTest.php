<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\UserResource\Pages\ListUsers;
use App\Filament\Resources\UserResource\Pages\ViewUser;
use App\Filament\Resources\UserResource\RelationManagers\ApplicationsRelationManager;
use App\Models\Application;
use App\Models\Organization;
use App\Models\Role;
use App\Models\User;
use App\Models\Webhook;
use Filament\Forms\Components\Select;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class FilterOptionsScopingTest extends IntegrationTestCase
{
    private User $owner;

    private Organization $foreign;

    protected function setUp(): void
    {
        parent::setUp();

        $this->owner = $this->createApiOrganizationOwner();
        $this->foreign = $this->createOrganization(['name' => 'Foreign organization']);
        Application::factory()->create(['name' => 'Foreign application', 'organization_id' => $this->foreign->id]);
        User::factory()->create(['name' => 'Foreign user', 'organization_id' => $this->foreign->id]);
        Role::create(['name' => 'Foreign role', 'guard_name' => 'web', 'organization_id' => $this->foreign->id]);
        Webhook::factory()->create(['name' => 'Foreign webhook', 'organization_id' => $this->foreign->id]);
        $this->actingAs($this->owner);
    }

    /**
     * @param  class-string  $page
     */
    #[Test]
    #[DataProvider('pages')]
    public function no_table_filter_offers_records_of_another_organization(string $page): void
    {
        if (! $page::getResource()::canViewAny()) {
            $this->assertFalse($page::getResource()::canViewAny());

            return;
        }

        $this->assertStringNotContainsString('Foreign', $this->filterOptions(Livewire::test($page)->instance()));
    }

    /**
     * @return array<string, array{class-string}>
     */
    public static function pages(): array
    {
        $pages = [];
        $root = dirname(__DIR__, 3).'/app/Filament/Resources';
        foreach ([...glob($root.'/*/Pages/List*.php'), ...glob($root.'/*/Pages/Manage*.php')] as $file) {
            $class = 'App\\Filament\\Resources\\'.str_replace('/', '\\', substr($file, strlen($root) + 1, -4));
            $pages[class_basename($class)] = [$class];
        }

        return $pages;
    }

    #[Test]
    public function the_applications_of_a_moved_user_show_only_the_own_organization(): void
    {
        $own = Application::factory()->create(['organization_id' => $this->owner->organization_id]);
        $previous = Application::where('name', 'Foreign application')->firstOrFail();
        $member = User::factory()->create(['organization_id' => $this->owner->organization_id]);
        $member->applications()->attach([$own->id, $previous->id], ['granted_at' => now()]);

        $table = Livewire::test(ApplicationsRelationManager::class, ['ownerRecord' => $member, 'pageClass' => ViewUser::class])
            ->assertCanSeeTableRecords([$own])
            ->assertCanNotSeeTableRecords([$previous]);

        $this->assertStringNotContainsString('Foreign', $this->filterOptions($table->instance()));
        Livewire::test(ListUsers::class)->assertTableColumnStateSet('applications_count', 1, $member);
    }

    private function filterOptions(object $component): string
    {
        $options = [];
        foreach ($component->getTableFiltersForm()->getFlatFields() as $field) {
            if ($field instanceof Select) {
                $options[] = [$field->getOptions(), $field->isSearchable() ? $field->getSearchResults('Foreign') : []];
            }
        }

        return (string) json_encode($options);
    }
}
