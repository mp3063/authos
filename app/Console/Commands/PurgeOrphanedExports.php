<?php

namespace App\Console\Commands;

use App\Models\AuditExport;
use App\Models\BulkImportJob;
use App\Models\ComplianceReport;
use App\Services\BulkUserDataService;
use App\Services\OldFiles;
use App\Services\OrganizationReportingService;
use Carbon\CarbonInterface;
use Illuminate\Console\Command;
use Illuminate\Filesystem\FilesystemAdapter;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Storage;

class PurgeOrphanedExports extends Command
{
    private const string OWN_NAMES = '/^(imports\/[^\/]+|errors\/import_\d+_errors\.csv|exports\/(errors_\d+[._]|users_export_\d+(_\d{14})?\.|audit-export-\d+-|org-\d+-)[^\/]*|compliance_reports\/\d+\/[a-z0-9]+_\d{8}_[0-9a-f-]{36}\.(pdf|json))$/';

    protected $signature = 'exports:purge-orphans
                            {--days=30 : Keep files younger than this many days}
                            {--dry-run : Report what would be deleted without writing}';

    protected $description = 'Delete old uploads, exports, error reports and compliance reports that no row refers to, and direct user exports and PDF reports older than a day';

    public function handle(OrganizationReportingService $reports, BulkUserDataService $userData): int
    {
        $days = (int) $this->option('days');
        if ($days < 1) {
            $this->error('The --days option must be at least 1');

            return self::FAILURE;
        }

        $dryRun = (bool) $this->option('dry-run');
        $cutoff = now()->subDays($days);
        $files = $reports->purgeExpiredReports($dryRun) + $userData->purgeExpiredExports($dryRun);

        foreach (array_unique(['local', (string) config('filesystems.default')]) as $name) {
            $disk = Storage::disk($name);

            foreach ($this->orphans($disk, $cutoff) as $path) {
                $files += $dryRun || $disk->delete($path) ? 1 : 0;
            }
        }

        $this->info(($dryRun ? 'Would delete' : 'Deleted')." {$files} files");

        return self::SUCCESS;
    }

    /**
     * @return array<int, string>
     */
    private function orphans(FilesystemAdapter $disk, CarbonInterface $cutoff): array
    {
        return collect(['imports', 'exports', 'errors', ...$disk->directories('compliance_reports')])
            ->flatMap(fn (string $directory): array => OldFiles::matching($disk, $directory, self::OWN_NAMES, $cutoff))
            ->chunk(500)
            ->flatMap(fn (Collection $paths): Collection => $paths->diff([
                ...BulkImportJob::query()->whereIn('file_path', $paths)->pluck('file_path'),
                ...BulkImportJob::query()->whereIn('error_file_path', $paths)->pluck('error_file_path'),
                ...AuditExport::query()->whereIn('file_path', $paths)->pluck('file_path'),
                ...ComplianceReport::query()->whereIn('file_path_pdf', $paths)->pluck('file_path_pdf'),
                ...ComplianceReport::query()->whereIn('file_path_json', $paths)->pluck('file_path_json'),
            ]))
            ->values()
            ->all();
    }
}
