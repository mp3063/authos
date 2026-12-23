<?php

namespace Tests\Integration\Organizations;

use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Models\Organization;
use App\Services\OrganizationReportingService;
use Illuminate\Support\Facades\DB;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class SessionTimeoutSettingTest extends IntegrationTestCase
{
    #[Test]
    #[TestWith([299, false])]
    #[TestWith([300, true])]
    #[TestWith([86400, true])]
    #[TestWith([86401, false])]
    public function every_endpoint_takes_the_same_number_of_seconds(int $seconds, bool $accepted): void
    {
        $organization = $this->createOrganization();
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        $settings = ['session_timeout' => $seconds];

        $answers = [
            $this->postJson('/api/v1/organizations', ['name' => 'Timed Org', 'settings' => $settings]),
            $this->putJson("/api/v1/organizations/{$organization->id}/settings", $settings),
            $this->putJson("/api/v1/organizations/{$organization->id}/settings", ['settings' => $settings]),
            $this->postJson('/api/v1/organizations/bulk/update-settings', ['organization_ids' => [$organization->id], 'settings' => $settings]),
        ];

        $this->assertSame($accepted ? [201, 200, 200, 200] : [422, 422, 422, 422], array_map(fn ($answer): int => $answer->status(), $answers));
        $this->assertSame($accepted, $organization->fresh()->settings['session_timeout'] === $seconds);
    }

    #[Test]
    #[TestWith([null])]
    #[TestWith([''])]
    public function an_empty_timeout_switches_it_off_at_every_endpoint(?string $empty): void
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        $settings = ['session_timeout' => $empty];
        $timed = fn (): Organization => Organization::factory()->create(['settings' => ['require_mfa' => true, 'session_timeout' => 900]]);

        $created = $this->postJson('/api/v1/organizations', ['name' => 'Untimed Org', 'settings' => $settings])->assertCreated()->json('id');
        $flat = $timed();
        $this->putJson("/api/v1/organizations/{$flat->id}/settings", $settings)->assertOk()->assertJsonPath('data.settings.session_timeout', null);
        $nested = $timed();
        $this->putJson("/api/v1/organizations/{$nested->id}/settings", ['settings' => $settings])->assertOk()->assertJsonPath('data.settings.session_timeout', null);
        $bulk = $timed();
        $this->postJson('/api/v1/organizations/bulk/update-settings', ['organization_ids' => [$bulk->id], 'settings' => $settings])->assertOk();

        $this->assertNull(Organization::findOrFail($created)->sessionTimeout());
        foreach ([$flat, $nested, $bulk] as $organization) {
            $this->assertEquals(['require_mfa' => true, 'session_timeout' => null], $organization->fresh()->settings);
            $this->assertNull($organization->fresh()->sessionTimeout());
        }
    }

    #[Test]
    #[TestWith([['password_expiry_days' => 30], 200])]
    #[TestWith([['require_mfa' => null], 422])]
    #[TestWith([['mfa_methods' => null], 422])]
    public function other_settings_leave_the_timeout_alone_and_do_not_take_null(array $settings, int $status): void
    {
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => true, 'session_timeout' => 900]]);
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        foreach ([$settings, ['settings' => $settings]] as $body) {
            $this->putJson("/api/v1/organizations/{$organization->id}/settings", $body)->assertStatus($status);
        }

        $this->assertEquals(['require_mfa' => true, 'session_timeout' => 900, ...array_filter($settings)], $organization->fresh()->settings);
    }

    #[Test]
    public function the_default_and_the_reset_are_an_hour(): void
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        $id = $this->postJson('/api/v1/organizations', ['name' => 'Default Org'])->assertCreated()->json('id');
        $this->assertSame(3600, Organization::findOrFail($id)->settings['session_timeout']);

        Organization::findOrFail($id)->update(['settings' => ['session_timeout' => 900]]);
        $this->postJson("/api/v1/organizations/{$id}/settings/reset")->assertOk();
        $this->assertSame(3600, Organization::findOrFail($id)->settings['session_timeout']);
    }

    #[Test]
    #[TestWith(['60', false])]
    #[TestWith(['an hour', false])]
    #[TestWith(['1800', true])]
    public function the_panel_refuses_a_timeout_outside_the_range(string $value, bool $accepted): void
    {
        $this->actingAs($this->createSuperAdmin(), 'web');
        $organization = Organization::factory()->create(['settings' => ['require_mfa' => false]]);

        foreach ([['session_timeout' => $value], [['key' => 'require_mfa', 'value' => false], ['key' => 'session_timeout', 'value' => $value]], json_encode(['session_timeout' => $value])] as $state) {
            $form = Livewire::test(EditOrganization::class, ['record' => $organization->getRouteKey()])
                ->set('data.settings', $state)
                ->call('save');

            $accepted ? $form->assertHasNoFormErrors() : $form->assertHasFormErrors(['settings']);
        }
        $this->assertSame($accepted ? 1800 : null, $organization->fresh()->sessionTimeout());
    }

    #[Test]
    #[TestWith([1800, 1800])]
    #[TestWith(['1800', 1800])]
    #[TestWith([30, 300])]
    #[TestWith([0, null])]
    #[TestWith([-5, null])]
    #[TestWith(['an hour', null])]
    #[TestWith([['minutes' => 5], null])]
    #[TestWith([null, null])]
    public function a_stored_value_is_read_as_seconds(mixed $stored, ?int $seconds): void
    {
        $this->assertSame($seconds, (new Organization(['settings' => ['session_timeout' => $stored]]))->sessionTimeout());
    }

    #[Test]
    #[TestWith([3600, true])]
    #[TestWith([0, false])]
    public function the_security_audit_names_a_timeout_only_when_there_is_one(int $stored, bool $configured): void
    {
        $organization = Organization::factory()->create(['settings' => ['session_timeout' => $stored]]);

        $report = json_encode(app(OrganizationReportingService::class)->generateSecurityAuditReport($organization->id));

        $this->assertStringContainsString('"session_timeout_configured":'.json_encode($configured), $report);
    }

    #[Test]
    public function the_migration_turns_minutes_into_seconds(): void
    {
        $stored = [5 => 300, 60 => 3600, 299 => 17940, 300 => 300, 1440 => 1440, 3600 => 3600, 0 => 0];
        $ids = [];
        foreach (array_keys($stored) as $value) {
            $ids[$value] = Organization::factory()->create(['settings' => ['require_mfa' => true, 'session_timeout' => $value]])->id;
        }
        $text = Organization::factory()->create(['settings' => ['session_timeout' => '30']]);
        $deleted = Organization::factory()->create(['settings' => ['session_timeout' => 30]]);
        $deleted->delete();
        $without = Organization::factory()->create(['settings' => ['require_mfa' => true]]);
        DB::table('organizations')->where('id', Organization::factory()->create()->id)->update(['settings' => null]);

        (require database_path('migrations/2026_12_23_090000_store_organization_session_timeouts_in_seconds.php'))->up();

        foreach ($stored as $value => $expected) {
            $this->assertEquals(['require_mfa' => true, 'session_timeout' => $expected], Organization::findOrFail($ids[$value])->settings);
        }
        $this->assertSame(1800, $text->fresh()->settings['session_timeout']);
        $this->assertSame(1800, Organization::withTrashed()->findOrFail($deleted->id)->settings['session_timeout']);
        $this->assertSame(['require_mfa' => true], $without->fresh()->settings);
    }
}
