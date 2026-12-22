<?php

namespace App\Console\Commands;

use App\Models\AuditExport;
use App\Models\BulkImportJob;
use App\Services\OrganizationReportingService;
use Illuminate\Console\Command;
use Illuminate\Filesystem\FilesystemAdapter;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Storage;

class PurgeOrphanedExports extends Command
{
    private const string OWN_NAMES = '/^(imports\/[^\/]+|exports\/(errors_\d+[._]|users_export_\d+(_\d{14})?\.|audit-export-\d+-|org-\d+-)[^\/]*)$/';

    protected $signature = 'exports:purge-orphans
                            {--days=30 : Keep files younger than this many days}
                            {--dry-run : Report what would be deleted without writing}';

    protected $description = 'Delete old uploads, exports and error reports that no job or export row refers to, and PDF reports older than a day';

    public function handle(OrganizationReportingService $reports): int
    {
        $days = (int) $this->option('days');
        if ($days < 1) {
            $this->error('The --days option must be at least 1');

            return self::FAILURE;
        }

        $dryRun = (bool) $this->option('dry-run');
        $cutoff = now()->subDays($days)->getTimestamp();
        $files = $reports->purgeExpiredReports($dryRun);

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
    private function orphans(FilesystemAdapter $disk, int $cutoff): array
    {
        return collect([...$disk->files('imports'), ...$disk->files('exports')])
            ->filter(fn (string $path): bool => preg_match(self::OWN_NAMES, $path) === 1 && $disk->lastModified($path) < $cutoff)
            ->chunk(500)
            ->flatMap(fn (Collection $paths): Collection => $paths->diff([
                ...BulkImportJob::query()->whereIn('file_path', $paths)->pluck('file_path'),
                ...BulkImportJob::query()->whereIn('error_file_path', $paths)->pluck('error_file_path'),
                ...AuditExport::query()->whereIn('file_path', $paths)->pluck('file_path'),
            ]))
            ->values()
            ->all();
    }
}
