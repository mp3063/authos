<?php

namespace Tests\Integration\Organizations;

use App\Filament\Resources\OrganizationResource\Pages\CreateOrganization;
use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Models\Organization;
use Closure;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class SettingsWritersTest extends IntegrationTestCase
{
    private const array STORED = ['allow_registration' => true, 'note' => 'old', 'security' => ['auto_pruning_enabled' => true]];

    /**
     * @return array<string, array{string, string}>
     */
    public static function writers(): array
    {
        return [
            'settings endpoint' => ['updateSettings', 'require_mfa'],
            'reset' => ['resetSettings', 'password_policy'],
            'bulk update' => ['bulkUpdate', 'require_mfa'],
            'LDAP configuration' => ['configureLdap', 'ldap_config'],
            'retention command' => ['prune', 'security.last_pruned_at'],
        ];
    }

    #[Test]
    #[DataProvider('writers')]
    public function a_change_made_after_a_writer_read_the_settings_survives(string $writer, string $writes): void
    {
        $organization = Organization::factory()->create(['settings' => self::STORED]);
        $write = $this->{$writer}($organization);
        $lock = Cache::lock("organization-settings:{$organization->id}", 10);
        $changes = 0;
        Event::listen('eloquent.retrieved: '.Organization::class, function () use (&$changes, $lock, $organization): void {
            if ($lock->get()) {
                DB::table('organizations')->where('id', $organization->id)->update(['settings' => json_encode(['allow_registration' => false, 'note' => ++$changes] + self::STORED)]);
                $lock->release();
            }
        });

        $write();

        $settings = json_decode(DB::table('organizations')->where('id', $organization->id)->value('settings'), true);
        $this->assertGreaterThan(0, $changes);
        $this->assertSame($changes, $settings['note']);
        $this->assertFalse($settings['allow_registration']);
        $this->assertNotNull(data_get($settings, $writes));
        $this->assertTrue($lock->get());
    }

    #[Test]
    public function a_bulk_policy_that_conflicts_with_a_change_made_meanwhile_is_refused(): void
    {
        $organization = Organization::factory()->create(['settings' => ['password_policy' => ['min_length' => 10]]]);
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        DB::listen(function (QueryExecuted $query) use ($organization): void {
            if (preg_match('/^select \* from "organizations" where "id" in \(/', $query->sql) === 1) {
                DB::table('organizations')->where('id', $organization->id)->update(['settings' => json_encode(['password_policy' => ['min_length' => 20]])]);
            }
        });

        $this->postJson('/api/v1/organizations/bulk/update-settings', ['organization_ids' => [$organization->id], 'settings' => ['password_policy' => ['max_length' => 12]]])
            ->assertUnprocessable()
            ->assertJsonValidationErrors('settings.password_policy.max_length');
    }

    #[Test]
    public function a_panel_form_saves_only_the_settings_changed_in_it(): void
    {
        $this->actingAs($this->createSuperAdmin(), 'web');
        $organization = Organization::factory()->create(['settings' => ['allow_registration' => true, 'session_timeout' => 3600, 'obsolete' => 'x', 'password_policy' => ['min_length' => 9]]]);
        $page = Livewire::test(EditOrganization::class, ['record' => $organization->getRouteKey()]);

        $organization->update(['settings' => ['allow_registration' => false, 'session_timeout' => 3600, 'obsolete' => 'x', 'password_policy' => ['min_length' => 12], 'ldap_config' => ['host' => 'ldap.example.com']]]);
        $page->fillForm(['name' => 'Renamed', 'settings' => ['allow_registration' => true, 'session_timeout' => '1800', 'password_policy' => '{"min_length":9}', 'added' => 'y']])
            ->call('save')
            ->assertHasNoFormErrors();

        $organization->refresh();
        $this->assertSame('Renamed', $organization->name);
        $this->assertEquals([
            'allow_registration' => false,
            'session_timeout' => '1800',
            'password_policy' => ['min_length' => 12],
            'ldap_config' => ['host' => 'ldap.example.com'],
            'added' => 'y',
        ], $organization->settings);
    }

    #[Test]
    #[TestWith(['{"min_length":20,"max_length":10}', false])]
    #[TestWith(['{"min_length":4}', false])]
    #[TestWith(['twelve characters', false])]
    #[TestWith(['{"min_length":10,"max_length":64}', true])]
    public function the_panel_checks_a_password_policy_like_the_api(string $policy, bool $accepted): void
    {
        $this->actingAs($this->createSuperAdmin(), 'web');
        $organization = Organization::factory()->create(['settings' => []]);

        $form = Livewire::test(EditOrganization::class, ['record' => $organization->getRouteKey()])
            ->fillForm(['settings' => ['password_policy' => $policy]])
            ->call('save');

        $accepted ? $form->assertHasNoFormErrors() : $form->assertHasFormErrors(['settings']);
        $this->assertSame($accepted, isset($organization->fresh()->settings['password_policy']));
    }

    #[Test]
    public function the_panel_starts_a_new_organization_with_the_defaults_of_the_app(): void
    {
        $this->actingAs($this->createSuperAdmin(), 'web');

        Livewire::test(CreateOrganization::class)
            ->fillForm(['name' => 'Fresh', 'slug' => 'fresh'])
            ->call('create')
            ->assertHasNoFormErrors();

        $this->assertEquals(Organization::DEFAULT_SETTINGS, Organization::where('slug', 'fresh')->sole()->settings);
    }

    private function updateSettings(Organization $organization): Closure
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        return fn () => $this->putJson("/api/v1/organizations/{$organization->id}/settings", ['require_mfa' => true])->assertOk();
    }

    private function resetSettings(Organization $organization): Closure
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        return fn () => $this->postJson("/api/v1/organizations/{$organization->id}/settings/reset")->assertOk();
    }

    private function bulkUpdate(Organization $organization): Closure
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        return fn () => $this->postJson('/api/v1/organizations/bulk/update-settings', ['organization_ids' => [$organization->id], 'settings' => ['require_mfa' => true]])->assertOk();
    }

    private function configureLdap(Organization $organization): Closure
    {
        $this->actingAsApiUserWithToken($this->createApiOrganizationOwner(['organization_id' => $organization->id]));

        return fn () => $this->postJson('/api/v1/enterprise/ldap/configure', [
            'host' => 'ldap.example.com', 'port' => 636, 'base_dn' => 'dc=example,dc=com', 'username' => 'cn=admin', 'password' => 'secret-Pw-1', 'use_ssl' => true, 'user_filter' => '(objectClass=person)', 'user_attribute' => 'uid',
        ])->assertOk();
    }

    private function prune(): Closure
    {
        return fn () => $this->artisan('compliance:enforce-retention')->assertSuccessful()->run();
    }
}
