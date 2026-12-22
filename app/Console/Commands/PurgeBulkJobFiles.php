<?php

namespace App\Console\Commands;

use App\Models\BulkImportJob;
use Illuminate\Console\Command;
use Illuminate\Support\Collection;

class PurgeBulkJobFiles extends Command
{
    protected $signature = 'bulk-jobs:purge-files
                            {--days=30 : Keep the files of jobs that changed within this many days}
                            {--dry-run : Report what would be deleted without writing}';

    protected $description = 'Delete the uploads, exports and error reports of old bulk jobs; the job rows stay';

    public function handle(): int
    {
        $days = (int) $this->option('days');
        if ($days < 1) {
            $this->error('The --days option must be at least 1');

            return self::FAILURE;
        }

        $dryRun = (bool) $this->option('dry-run');
        $cutoff = now()->subDays($days);
        $files = 0;

        BulkImportJob::query()->withPurgeableFiles($cutoff)->chunkById(100, function (Collection $jobs) use ($cutoff, $dryRun, &$files): void {
            foreach ($jobs as $job) {
                $old = $job->updated_at->lt($cutoff);
                $files += ($job->file_path !== null ? 1 : 0) + ($old && $job->error_file_path !== null ? 1 : 0);

                if (! $dryRun) {
                    $old ? $job->discardFiles() : $job->discardUpload();
                }
            }
        });

        $this->info(($dryRun ? 'Would delete' : 'Deleted')." {$files} files of bulk jobs");

        return self::SUCCESS;
    }
}
