<?php

namespace Tests\Integration\Enterprise;

use App\Models\AuditExport;
use App\Models\User;
use Illuminate\Console\Scheduling\Event;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Facades\URL;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class PurgeAuditExportFilesTest extends IntegrationTestCase
{
    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        $this->owner = $this->createApiOrganizationOwner(['organization_id' => $this->createOrganization()->id]);
    }

    #[Test]
    public function it_deletes_old_files_and_keeps_the_rows(): void
    {
        $old = $this->export('completed', 31);
        $recent = $this->export('completed', 29);
        $running = $this->export('processing', 90);

        $this->artisan('audit-exports:purge-files')->expectsOutputToContain('Deleted 1 files')->assertSuccessful();

        $this->assertDatabaseHas('audit_exports', ['id' => $old->id, 'file_path' => null]);
        $this->assertEqualsCanonicalizing([$recent->file_path, $running->file_path], Storage::disk('local')->allFiles());
    }

    #[Test]
    public function it_also_deletes_a_copy_left_on_the_public_disk(): void
    {
        Storage::fake('public');
        $old = $this->export('completed', 31);
        Storage::disk('public')->put($old->file_path, 'id');

        $this->artisan('audit-exports:purge-files')->assertSuccessful();

        Storage::disk('public')->assertMissing($old->file_path);
    }

    #[Test]
    public function a_dry_run_or_a_period_below_one_day_deletes_nothing(): void
    {
        $this->export('completed', 31);

        $this->artisan('audit-exports:purge-files', ['--dry-run' => true])->expectsOutputToContain('Would delete 1 files')->assertSuccessful();
        $this->artisan('audit-exports:purge-files', ['--days' => '0'])->assertFailed();

        $this->assertCount(1, Storage::disk('local')->allFiles());
    }

    #[Test]
    public function a_purged_export_answers_not_found(): void
    {
        $export = $this->export('completed', 31);
        $this->artisan('audit-exports:purge-files')->assertSuccessful();

        $this->actingAsApiUserWithToken($this->owner, ['enterprise.audit.read'])
            ->getJson("/api/v1/enterprise/audit/exports/{$export->id}/download")
            ->assertNotFound();
        $this->getJson(URL::temporarySignedRoute('api.organizations.exports.download', now()->addHour(), [
            'id' => $this->owner->organization_id,
            'exportId' => $export->id,
        ]))->assertNotFound();
    }

    #[Test]
    public function it_runs_every_day(): void
    {
        $event = collect(app(Schedule::class)->events())->sole(fn (Event $event): bool => str_contains((string) $event->command, 'audit-exports:purge-files'));

        $this->assertSame('10 4 * * *', $event->expression);
    }

    private function export(string $status, int $daysOld): AuditExport
    {
        return $this->travelTo(now()->subDays($daysOld), function () use ($status): AuditExport {
            $export = AuditExport::factory()->create([
                'organization_id' => $this->owner->organization_id,
                'user_id' => $this->owner->id,
                'status' => $status,
                'file_path' => 'exports/audit-export-'.fake()->unique()->uuid().'.csv',
            ]);
            Storage::disk('local')->put($export->file_path, 'id');

            return $export;
        });
    }
}
