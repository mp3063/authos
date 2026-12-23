<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\SSOConfigurationResource\Pages\ListSSOConfigurations;
use App\Filament\Resources\SSOConfigurationResource\Pages\ViewSSOConfiguration;
use App\Filament\Resources\SSOSessionResource\Pages\ListSSOSessions;
use App\Filament\Resources\SSOSessionResource\Pages\ViewSSOSession;
use App\Models\Organization;
use App\Models\SSOConfiguration;
use App\Models\SSOSession;
use Filament\Notifications\Notification;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Feature\Filament\Concerns\CallsHiddenActions;
use Tests\Integration\IntegrationTestCase;

class SsoActionAuthorizationTest extends IntegrationTestCase
{
    use CallsHiddenActions;

    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = $this->createOrganization();
    }

    private function actingAsRole(string $role): void
    {
        $this->actingAs($this->createUser(['organization_id' => $this->organization->id], $role));
    }

    private function configuration(bool $active): SSOConfiguration
    {
        return SSOConfiguration::factory()->oidc()->forOrganization($this->organization)->create(['is_active' => $active]);
    }

    #[Test]
    public function it_hides_and_forbids_enable_and_disable_for_a_role_without_the_permission(): void
    {
        $this->actingAsRole('Organization Admin');
        $inactive = $this->configuration(false);
        $active = $this->configuration(true);

        $list = Livewire::test(ListSSOConfigurations::class)
            ->assertTableActionHidden('enable', $inactive)
            ->assertTableActionHidden('disable', $active);
        $this->forceTableAction($list, 'enable', $inactive);
        $this->forceTableAction($list, 'disable', $active);

        $viewInactive = Livewire::test(ViewSSOConfiguration::class, ['record' => $inactive->getRouteKey()])->assertActionHidden('enable');
        $this->forcePageAction($viewInactive, 'enable');
        $viewActive = Livewire::test(ViewSSOConfiguration::class, ['record' => $active->getRouteKey()])->assertActionHidden('disable');
        $this->forcePageAction($viewActive, 'disable');

        $this->assertFalse($inactive->fresh()->is_active);
        $this->assertTrue($active->fresh()->is_active);
    }

    #[Test]
    public function an_owner_can_enable_and_disable_a_configuration(): void
    {
        $this->actingAsRole('Organization Owner');
        $inactive = $this->configuration(false);
        $active = $this->configuration(true);

        Livewire::test(ListSSOConfigurations::class)
            ->assertTableActionVisible('enable', $inactive)
            ->callTableAction('enable', $inactive)
            ->callTableAction('disable', $active);

        $this->assertTrue($inactive->fresh()->is_active);
        $this->assertFalse($active->fresh()->is_active);
    }

    #[Test]
    public function the_view_page_redacts_secrets_in_the_configuration(): void
    {
        $this->actingAsRole('Auditor');
        $configuration = $this->configuration(true);
        $configuration->update(['configuration' => $configuration->configuration + ['nested' => ['bind_password' => 'nested-leak-1'], 'privateKey' => 'camel-leak-2', 'apiKey' => 'camel-leak-3', 'clientsecret' => 'lower-leak-4', 'CLIENTSECRET' => 'upper-leak-5', 'bindPassword' => 'bind-leak-6', 'deep' => ['encryption_key' => 'deep-leak-7'], 'access_token' => 'token-leak-8']]);
        $secret = $configuration->configuration['client_secret'];
        $clientId = $configuration->configuration['client_id'];

        Livewire::test(ViewSSOConfiguration::class, ['record' => $configuration->getRouteKey()])
            ->assertSuccessful()
            ->assertSee($clientId)
            ->assertDontSee($secret)
            ->assertDontSee('nested-leak-1')
            ->assertDontSee('camel-leak-2')
            ->assertDontSee('camel-leak-3')
            ->assertDontSee('lower-leak-4')
            ->assertDontSee('upper-leak-5')
            ->assertDontSee('bind-leak-6')
            ->assertDontSee('deep-leak-7')
            ->assertDontSee('token-leak-8')
            ->assertSee($configuration->configuration['token_endpoint'], false);
    }

    #[Test]
    public function it_hides_and_forbids_terminate_for_a_role_without_the_permission(): void
    {
        $this->actingAsRole('Auditor');
        $member = $this->createUser(['organization_id' => $this->organization->id], 'User');
        $session = SSOSession::factory()->forUser($member)->create();
        $other = SSOSession::factory()->forUser($member)->create();

        $list = Livewire::test(ListSSOSessions::class)->assertTableActionHidden('terminate', $session);
        $this->forceTableAction($list, 'terminate', $session);
        $this->forceTableBulkAction($list, 'terminate', [$other]);

        $view = Livewire::test(ViewSSOSession::class, ['record' => $session->getRouteKey()])->assertActionHidden('terminate');
        $this->forcePageAction($view, 'terminate');

        $this->assertTrue($session->fresh()->isActive());
        $this->assertTrue($other->fresh()->isActive());
    }

    #[Test]
    public function an_admin_can_terminate_a_members_session(): void
    {
        $this->actingAsRole('Organization Admin');
        $member = $this->createUser(['organization_id' => $this->organization->id], 'User');
        $session = SSOSession::factory()->forUser($member)->create();

        Livewire::test(ListSSOSessions::class)
            ->assertTableActionVisible('terminate', $session)
            ->callTableAction('terminate', $session);

        $this->assertFalse($session->fresh()->isActive());
    }

    #[Test]
    public function ending_many_sessions_takes_one_update_and_leaves_finished_ones_alone(): void
    {
        $this->actingAsRole('Organization Admin');
        $admin = auth()->user();
        $member = $this->createUser(['organization_id' => $this->organization->id], 'User');
        $active = SSOSession::factory()->count(3)->forUser($member)->create();
        $ended = SSOSession::factory()->forUser($member)->create(['logged_out_at' => now()->subHour(), 'logged_out_by' => $member->id]);
        $expired = SSOSession::factory()->forUser($member)->create(['expires_at' => now()->subHour()]);
        $unselected = SSOSession::factory()->forUser($member)->create();
        $active->first()->update(['metadata' => ['pending' => true]]);
        $list = Livewire::test(ListSSOSessions::class);
        $updates = 0;
        DB::listen(function (QueryExecuted $query) use (&$updates): void {
            $updates += (int) str_starts_with($query->sql, 'update "sso_sessions"');
        });

        $list->callTableBulkAction('terminate', [...$active, $ended, $expired])->assertNotified(
            Notification::make()->title('Sessions terminated')->body('Terminated 3 active session(s).')->success()
        );

        $this->assertSame(1, $updates);
        $this->assertSame([$admin->id], SSOSession::query()->whereKey($active->modelKeys())->whereNotNull('logged_out_at')->distinct()->pluck('logged_out_by')->all());
        $this->assertSame(3, SSOSession::query()->whereKey($active->modelKeys())->whereNotNull('logged_out_at')->count());
        $this->assertSame($member->id, $ended->fresh()->logged_out_by);
        $this->assertNull($expired->fresh()->logged_out_at);
        $this->assertTrue($unselected->fresh()->isActive());
    }
}
