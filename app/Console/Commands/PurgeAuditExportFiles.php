<?php

namespace App\Console\Commands;

use App\Models\AuditExport;
use Illuminate\Console\Command;
use Illuminate\Support\Collection;

class PurgeAuditExportFiles extends Command
{
    protected $signature = 'audit-exports:purge-files
                            {--days=30 : Keep the files of exports that changed within this many days}
                            {--dry-run : Report what would be deleted without writing}';

    protected $description = 'Delete the files of old audit and organization data exports; the rows stay';

    public function handle(): int
    {
        $days = (int) $this->option('days');
        if ($days < 1) {
            $this->error('The --days option must be at least 1');

            return self::FAILURE;
        }

        $dryRun = (bool) $this->option('dry-run');
        $files = 0;

        AuditExport::query()
            ->whereIn('status', ['completed', 'failed'])
            ->whereNotNull('file_path')
            ->where('updated_at', '<', now()->subDays($days))
            ->chunkById(100, function (Collection $exports) use ($dryRun, &$files): void {
                $files += $dryRun ? $exports->count() : $exports->sum(fn (AuditExport $export): int => $export->discardFile());
            });

        $this->info(($dryRun ? 'Would delete' : 'Deleted')." {$files} files");

        return self::SUCCESS;
    }
}
