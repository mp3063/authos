<?php

namespace Tests\Integration\BulkOperations;

use App\Models\AuditExport;
use App\Models\BulkImportJob;
use App\Models\ComplianceReport;
use Illuminate\Console\Scheduling\Event;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Storage;
use League\Flysystem\DirectoryListing;
use League\Flysystem\FileAttributes;
use League\Flysystem\FilesystemOperator;
use League\Flysystem\UnableToRetrieveMetadata;
use Mockery;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class PurgeOrphanedExportsTest extends IntegrationTestCase
{
    private const array ORPHANS = [
        'errors/import_7_errors.csv',
        'exports/audit-export-7-2026-10-07-135641.json',
        'exports/errors_7.csv',
        'exports/errors_7_20261007135641.csv',
        'exports/org-7-users-2026-10-07_135645.xlsx',
        'exports/users_export_7.csv',
        'exports/users_export_7_20261007135641.csv',
        'imports/abc.csv',
    ];

    private const array UNKNOWN = ['exports/keep-me.csv', 'compliance_reports/1.pdf', 'avatars/1.png'];

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        foreach ([...self::ORPHANS, ...self::UNKNOWN] as $path) {
            Storage::disk('local')->put($path, 'data');
        }
    }

    #[Test]
    public function it_deletes_known_files_without_a_row(): void
    {
        $this->travel(31)->days();

        $this->artisan('exports:purge-orphans')->expectsOutputToContain('Deleted 8 files')->assertSuccessful();

        $this->assertEqualsCanonicalizing(self::UNKNOWN, Storage::disk('local')->allFiles());
    }

    #[Test]
    public function it_keeps_files_a_row_refers_to(): void
    {
        BulkImportJob::factory()->create(['file_path' => 'imports/abc.csv', 'error_file_path' => 'exports/errors_7.csv']);
        AuditExport::factory()->create(['file_path' => 'exports/audit-export-7-2026-10-07-135641.json']);
        $this->travel(31)->days();

        $this->artisan('exports:purge-orphans')->expectsOutputToContain('Deleted 5 files')->assertSuccessful();

        Storage::disk('local')->assertExists(['imports/abc.csv', 'exports/errors_7.csv', 'exports/audit-export-7-2026-10-07-135641.json']);
    }

    #[Test]
    public function it_keeps_recent_files_and_deletes_nothing_in_a_dry_run(): void
    {
        $this->artisan('exports:purge-orphans')->expectsOutputToContain('Deleted 0 files')->assertSuccessful();
        $this->artisan('exports:purge-orphans', ['--days' => '0'])->assertFailed();
        $this->travel(31)->days();
        $this->artisan('exports:purge-orphans', ['--dry-run' => true])->expectsOutputToContain('Would delete 8 files')->assertSuccessful();

        $this->assertCount(11, Storage::disk('local')->allFiles());
    }

    #[Test]
    public function it_finds_private_reports_and_user_exports_when_the_default_disk_is_public(): void
    {
        config(['filesystems.default' => 'public']);
        Storage::fake('public');
        $files = ['reports/acme_user_activity_report_2026-10-07_13-56-41.pdf', 'exports/users_export_acme_2026-10-07_13-56-41.csv'];
        foreach ($files as $path) {
            Storage::disk('local')->put($path, 'data');
        }
        $this->travel(25)->hours();

        $this->artisan('exports:purge-orphans')->expectsOutputToContain('Deleted 2 files')->assertSuccessful();

        Storage::disk('local')->assertMissing($files);
    }

    #[Test]
    public function it_deletes_pdf_reports_after_a_day(): void
    {
        Storage::disk('local')->put('reports/acme_user_activity_report_2026-10-07_13-56-41.pdf', 'pdf');
        Storage::disk('local')->put('reports/other.pdf', 'pdf');
        $this->artisan('exports:purge-orphans')->assertSuccessful();
        Storage::disk('local')->assertExists('reports/acme_user_activity_report_2026-10-07_13-56-41.pdf');
        $this->travel(25)->hours();

        $this->artisan('exports:purge-orphans')->assertSuccessful();

        Storage::disk('local')->assertMissing('reports/acme_user_activity_report_2026-10-07_13-56-41.pdf');
        Storage::disk('local')->assertExists('reports/other.pdf');
    }

    #[Test]
    public function it_deletes_direct_user_exports_after_a_day_and_no_other_export(): void
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $this->createOrganization()->id]);
        $this->actingAs($owner, 'api')
            ->postJson("/api/v1/organizations/{$owner->organization_id}/bulk/export-users", ['format' => 'csv'])
            ->assertOk();
        [$export] = array_values(array_diff(Storage::disk('local')->files('exports'), self::ORPHANS, self::UNKNOWN));

        $this->artisan('exports:purge-orphans')->assertSuccessful();
        Storage::disk('local')->assertExists($export);

        $this->travel(25)->hours();
        $this->artisan('exports:purge-orphans')->expectsOutputToContain('Deleted 1 files')->assertSuccessful();
        Storage::disk('local')->assertMissing($export);
        $this->assertCount(11, Storage::disk('local')->allFiles());
    }

    #[Test]
    public function it_deletes_compliance_report_files_without_a_row(): void
    {
        $orphaned = ComplianceReport::factory()->completed()->create();
        $kept = ComplianceReport::factory()->expired()->create();
        $keptFiles = [$kept->file_path_pdf, $kept->file_path_json, "compliance_reports/{$kept->organization_id}/notes.pdf"];
        foreach ([$orphaned->file_path_pdf, $orphaned->file_path_json, ...$keptFiles] as $path) {
            Storage::disk('local')->put($path, 'report');
        }
        $orphaned->organization->forceDelete();
        $this->assertModelMissing($orphaned);

        $this->artisan('exports:purge-orphans')->expectsOutputToContain('Deleted 0 files')->assertSuccessful();
        $this->travel(31)->days();
        $this->artisan('exports:purge-orphans')->expectsOutputToContain('Deleted 10 files')->assertSuccessful();

        $this->assertEqualsCanonicalizing([...self::UNKNOWN, ...$keptFiles], Storage::disk('local')->allFiles());
    }

    #[Test]
    public function it_goes_on_when_the_age_of_a_single_file_cannot_be_read(): void
    {
        Storage::disk('local')->put('reports/acme_user_activity_report_2026-10-07_13-56-41.pdf', 'pdf');
        Storage::disk('local')->put('exports/users_export_acme_2026-10-07_13-56-41.csv', 'email');
        $disk = Mockery::mock(Storage::disk('local'))->makePartial();
        $disk->shouldReceive('lastModified')->andThrow(UnableToRetrieveMetadata::lastModified('imports/abc.csv'));
        Storage::set('local', $disk);
        $this->travel(31)->days();

        $this->artisan('exports:purge-orphans')->expectsOutputToContain('Deleted 10 files')->assertSuccessful();

        $this->assertEqualsCanonicalizing(self::UNKNOWN, $disk->allFiles());
    }

    #[Test]
    public function it_keeps_a_file_whose_age_the_listing_does_not_give(): void
    {
        $driver = Mockery::mock(FilesystemOperator::class);
        $driver->shouldReceive('listContents')->andReturnUsing(
            fn (string $directory): DirectoryListing => new DirectoryListing($directory === 'imports' ? [new FileAttributes('imports/abc.csv')] : []),
        );
        $disk = Mockery::mock(Storage::disk('local'))->makePartial();
        $disk->shouldReceive('getDriver')->andReturn($driver);
        Storage::set('local', $disk);

        $this->artisan('exports:purge-orphans')->expectsOutputToContain('Deleted 0 files')->assertSuccessful();

        $disk->assertExists('imports/abc.csv');
    }

    #[Test]
    public function it_runs_every_day_on_every_server(): void
    {
        $event = collect(app(Schedule::class)->events())->sole(fn (Event $event): bool => str_contains((string) $event->command, 'exports:purge-orphans'));

        $this->assertSame('20 4 * * *', $event->expression);
        $this->assertFalse($event->onOneServer);
    }
}
