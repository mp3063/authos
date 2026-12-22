<?php

namespace Tests\Integration\BulkOperations;

use App\Models\Application;
use App\Models\User;
use Illuminate\Support\Facades\Storage;
use PhpOffice\PhpSpreadsheet\IOFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class DirectUserExportTest extends IntegrationTestCase
{
    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        $this->owner = $this->createApiOrganizationOwner(['email' => 'owner@example.com', 'created_at' => '2026-01-01', 'mfa_methods' => null]);
        User::factory()->create(['organization_id' => $this->owner->organization_id, 'email' => 'off@example.com', 'is_active' => false, 'created_at' => '2026-02-01', 'mfa_methods' => null]);
        User::factory()->create(['organization_id' => $this->owner->organization_id, 'email' => 'mfa@example.com', 'mfa_methods' => ['totp'], 'created_at' => '2026-03-01']);
    }

    /**
     * @param  array<string, string>  $filters
     * @param  array<int, string>  $expected
     */
    #[Test]
    #[DataProvider('filters')]
    public function it_applies_the_filters_it_accepts(array $filters, array $expected): void
    {
        $this->assertEqualsCanonicalizing($expected, array_column($this->export(['format' => 'csv', 'filters' => $filters]), 'Email'));
    }

    /**
     * @return array<string, array{array<string, string>, array<int, string>}>
     */
    public static function filters(): array
    {
        return [
            'none' => [[], ['owner@example.com', 'off@example.com', 'mfa@example.com']],
            'active' => [['is_active' => 'true'], ['owner@example.com', 'mfa@example.com']],
            'inactive' => [['is_active' => '0'], ['off@example.com']],
            'with mfa' => [['has_mfa' => '1'], ['mfa@example.com']],
            'without mfa' => [['has_mfa' => 'false'], ['owner@example.com', 'off@example.com']],
            'role' => [['role' => 'Organization Owner'], ['owner@example.com']],
            'created after' => [['created_after' => '2026-02-01'], ['off@example.com', 'mfa@example.com']],
            'created before' => [['created_before' => '2026-02-01'], ['owner@example.com', 'off@example.com']],
        ];
    }

    #[Test]
    #[DataProvider('formats')]
    public function it_leaves_out_applications_of_another_organization(string $format): void
    {
        foreach (['Own shop' => $this->owner->organization_id, 'Foreign shop' => $this->createOrganization()->id] as $name => $organizationId) {
            $this->owner->applications()->attach(Application::factory()->create(['name' => $name, 'organization_id' => $organizationId])->id, ['granted_at' => now()]);
        }

        $rows = (string) json_encode($this->export(['format' => $format, 'include_applications' => true]));

        $this->assertStringContainsString('Own shop', $rows);
        $this->assertStringNotContainsString('Foreign shop', $rows);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function formats(): array
    {
        return ['csv' => ['csv'], 'xlsx' => ['xlsx']];
    }

    #[Test]
    public function the_role_filter_works_for_a_super_admin_in_another_organization(): void
    {
        $this->createApiOrganizationOwner(['email' => 'moved@example.com'])->update(['organization_id' => $this->owner->organization_id]);
        $organizationId = $this->owner->organization_id;
        $admin = $this->createApiSuperAdmin();

        $listed = $this->actingAs($admin, 'api')->getJson("/api/v1/organizations/{$organizationId}/users?filter[role]=Organization%20Owner")->assertOk()->json('data.*.email');
        $exported = array_column($this->export(['format' => 'csv', 'filters' => ['role' => 'Organization Owner']], $admin), 'Email');

        $this->assertSame([['owner@example.com'], ['owner@example.com']], [$listed, $exported]);
        $this->assertSame(['owner@example.com'], $this->getJson("/api/v1/users?organization_id={$organizationId}&role=Organization%20Owner")->assertOk()->json('data.*.email'));
    }

    #[Test]
    public function the_role_filter_finds_a_global_role(): void
    {
        $admin = $this->createApiSuperAdmin();
        $admin->update(['organization_id' => $this->owner->organization_id, 'email' => 'root@example.com']);

        $this->assertSame(['root@example.com'], array_column($this->export(['format' => 'csv', 'filters' => ['role' => 'Super Admin']], $admin), 'Email'));
    }

    #[Test]
    public function the_json_format_contains_json(): void
    {
        $this->owner->applications()->attach(Application::factory()->create(['name' => 'Shop', 'organization_id' => $this->owner->organization_id])->id, ['granted_at' => now()]);
        $filters = ['role' => 'Organization Owner'];

        $this->requestExport(['format' => 'json', 'filters' => $filters, 'include_roles' => true, 'include_applications' => true]);

        [$path] = Storage::disk('local')->files('exports');
        $this->assertSame([[
            'id' => $this->owner->id,
            'name' => $this->owner->name,
            'email' => 'owner@example.com',
            'created_at' => '2026-01-01T00:00:00.000000Z',
            'last_login_at' => null,
            'mfa_enabled' => false,
            'is_active' => true,
            'roles' => ['Organization Owner'],
            'custom_roles' => [],
            'applications' => ['Shop'],
        ]], json_decode((string) Storage::disk('local')->get($path), true));
    }

    /**
     * @param  array<int, string>  $fields
     * @param  array<int, string>  $columns
     */
    #[Test]
    #[DataProvider('columnSelections')]
    public function it_exports_only_the_requested_fields(string $format, array $fields, array $columns): void
    {
        $rows = $this->export(['format' => $format, 'fields' => $fields, 'filters' => ['role' => 'Organization Owner']]);

        $this->assertSame([$columns], array_map(array_keys(...), $rows));
    }

    /**
     * @return array<string, array{string, array<int, string>, array<int, string>}>
     */
    public static function columnSelections(): array
    {
        $everything = ['id', 'name', 'email', 'is_active', 'created_at', 'updated_at', 'last_login_at', 'roles', 'applications'];

        return [
            'csv, one field' => ['csv', ['email'], ['Email']],
            'xlsx, one field' => ['xlsx', ['email'], ['Email']],
            'csv, roles' => ['csv', ['email', 'roles'], ['Email', 'Roles', 'Custom Roles']],
            'csv, no selection' => ['csv', [], ['ID', 'Name', 'Email', 'Created At', 'Last Login', 'MFA Enabled', 'Status']],
            'csv, everything' => ['csv', $everything, ['ID', 'Name', 'Email', 'Created At', 'Updated At', 'Last Login', 'Status', 'Roles', 'Custom Roles', 'Applications']],
            'xlsx, everything' => ['xlsx', $everything, ['ID', 'Name', 'Email', 'Created At', 'Updated At', 'Last Login', 'Status', 'Roles', 'Custom Roles', 'Applications', 'Application Login Counts']],
        ];
    }

    #[Test]
    public function each_requested_column_holds_its_own_value(): void
    {
        $this->owner->forceFill(['updated_at' => '2026-01-05 10:00:00'])->saveQuietly();

        $rows = $this->export(['format' => 'csv', 'fields' => ['updated_at', 'is_active', 'email'], 'filters' => ['role' => 'Organization Owner']]);

        $this->assertSame([['Email' => 'owner@example.com', 'Updated At' => '2026-01-05 10:00:00', 'Status' => 'Active']], $rows);
    }

    #[Test]
    public function the_json_format_contains_only_the_requested_fields(): void
    {
        $this->requestExport(['format' => 'json', 'fields' => ['email', 'applications'], 'filters' => ['role' => 'Organization Owner']]);

        [$path] = Storage::disk('local')->files('exports');
        $this->assertSame([['email' => 'owner@example.com', 'applications' => []]], json_decode((string) Storage::disk('local')->get($path), true));
    }

    #[Test]
    public function the_csv_format_does_not_carry_formulas(): void
    {
        $this->owner->update(['name' => '=HYPERLINK("https://evil.example")']);

        $rows = $this->export(['format' => 'csv', 'filters' => ['role' => 'Organization Owner']]);

        $this->assertSame('\'=HYPERLINK("https://evil.example")', $rows[0]['Name']);
    }

    #[Test]
    public function the_json_format_leaves_out_what_was_not_asked_for(): void
    {
        $this->requestExport(['format' => 'json']);

        [$path] = Storage::disk('local')->files('exports');
        $rows = json_decode((string) Storage::disk('local')->get($path), true);
        $this->assertCount(3, $rows);
        $this->assertSame(['id', 'name', 'email', 'created_at', 'last_login_at', 'mfa_enabled', 'is_active'], array_keys($rows[0]));
    }

    #[Test]
    public function it_ignores_options_smuggled_in_as_filters(): void
    {
        $foreign = Application::factory()->create(['organization_id' => $this->createOrganization()->id]);
        $this->owner->applications()->attach($foreign->id, ['granted_at' => now(), 'login_count' => 7]);

        $rows = $this->export(['format' => 'xlsx', 'filters' => ['include_activity' => true, 'application_ids' => [$foreign->id]]]);

        $this->assertCount(3, $rows);
        $this->assertArrayNotHasKey('Total Logins', $rows[0]);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<int, array<string, mixed>>
     */
    private function export(array $input, ?User $caller = null): array
    {
        $this->requestExport($input, $caller);
        [$path] = Storage::disk('local')->files('exports');
        $rows = IOFactory::load(Storage::disk('local')->path($path))->getActiveSheet()->toArray();

        return array_map(fn (array $row): array => array_combine($rows[0], $row), array_slice($rows, 1));
    }

    /**
     * @param  array<string, mixed>  $input
     */
    private function requestExport(array $input, ?User $caller = null): void
    {
        $this->actingAs($caller ?? $this->owner, 'api')->postJson("/api/v1/organizations/{$this->owner->organization_id}/bulk/export-users", $input)->assertOk();
    }
}
