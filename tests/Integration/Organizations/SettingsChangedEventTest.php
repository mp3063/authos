<?php

namespace Tests\Integration\Organizations;

use App\Events\OrganizationSettingsChangedEvent;
use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Models\Organization;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class SettingsChangedEventTest extends IntegrationTestCase
{
    private const array SETTINGS = ['require_mfa' => false, 'session_timeout' => 900, 'password_policy' => ['min_length' => 9], 'note' => 'kept'];

    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create(['settings' => self::SETTINGS]);
        Event::fake([OrganizationSettingsChangedEvent::class]);
    }

    #[Test]
    public function the_settings_endpoint_names_only_what_changed(): void
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        $url = "/api/v1/organizations/{$this->organization->id}/settings";

        $this->putJson($url, ['require_mfa' => false, 'session_timeout' => 900])->assertOk();
        $this->assertChanged([]);

        $this->putJson($url, ['require_mfa' => false, 'session_timeout' => null, 'password_policy' => ['min_length' => 12]])->assertOk();
        $this->assertChanged(['session_timeout', 'password_policy']);
    }

    #[Test]
    public function a_reset_names_changed_added_and_removed_settings(): void
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        $this->postJson("/api/v1/organizations/{$this->organization->id}/settings/reset")->assertOk();

        $this->assertChanged(['session_timeout', 'password_policy', 'note', 'allow_registration']);
    }

    #[Test]
    public function the_order_of_the_stored_keys_is_not_a_change(): void
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        $stored = array_map(fn (mixed $value): mixed => is_array($value) ? array_reverse($value) : $value, array_reverse(Organization::DEFAULT_SETTINGS));
        DB::table('organizations')->where('id', $this->organization->id)->update(['settings' => json_encode($stored)]);

        $this->postJson("/api/v1/organizations/{$this->organization->id}/settings/reset")->assertOk();

        $this->assertChanged([]);
    }

    #[Test]
    public function the_nightly_pruning_of_logs_is_not_a_settings_change(): void
    {
        $this->organization->update(['settings' => ['security' => ['auto_pruning_enabled' => true]]]);
        Event::fake([OrganizationSettingsChangedEvent::class]);

        $this->artisan('compliance:enforce-retention')->assertSuccessful();

        $this->assertNotNull($this->organization->fresh()->settings['security']['last_pruned_at']);
        $this->assertChanged([]);

        $this->organization->fresh()->update(['settings' => ['security' => ['auto_pruning_enabled' => false]]]);
        $this->assertChanged(['security']);
    }

    #[Test]
    public function a_bulk_update_sends_one_event_for_each_organization_it_changes(): void
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        $unchanged = Organization::factory()->create(['settings' => ['require_mfa' => true]]);

        $this->postJson('/api/v1/organizations/bulk/update-settings', [
            'organization_ids' => [$this->organization->id, $unchanged->id],
            'settings' => ['require_mfa' => true],
        ])->assertOk();

        $this->assertChanged(['require_mfa']);
    }

    #[Test]
    public function the_panel_form_names_the_changed_settings_and_is_silent_about_a_new_name(): void
    {
        $this->actingAs($this->createSuperAdmin(), 'web');
        $page = fn () => Livewire::test(EditOrganization::class, ['record' => $this->organization->getRouteKey()]);

        $page()->fillForm(['name' => 'Renamed'])->call('save')->assertHasNoFormErrors();
        $this->assertSame('Renamed', $this->organization->fresh()->name);
        $this->assertChanged([]);

        $page()->fillForm(['settings' => ['session_timeout' => '1800', 'require_mfa' => false, 'password_policy' => '{"min_length":9}']])
            ->call('save')->assertHasNoFormErrors();
        $this->assertChanged(['session_timeout', 'note']);
    }

    /**
     * @param  array<int, string>  $names
     */
    private function assertChanged(array $names): void
    {
        $events = Event::dispatched(OrganizationSettingsChangedEvent::class)->map(fn (array $arguments): array => $arguments[0]->getPayload());

        $this->assertCount($names === [] ? 0 : 1, $events);
        if ($names !== []) {
            $this->assertSame($this->organization->id, $events->first()['organization_id']);
            $this->assertEqualsCanonicalizing($names, $events->first()['data']['changed_settings']);
        }
    }
}
