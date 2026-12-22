<?php

namespace App\Console\Commands;

use App\Models\BulkImportJob;
use App\Services\BulkUserDataService;
use Carbon\CarbonInterface;
use Illuminate\Console\Command;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;

class PurgeBulkJobFiles extends Command
{
    protected $signature = 'bulk-jobs:purge-files
                            {--days=30 : Keep the files of jobs that changed within this many days}
                            {--dry-run : Report what would be deleted without writing}';

    protected $description = 'Delete the files and rejected rows of old bulk jobs and direct user exports older than a day; the job rows stay';

    private int $jobsWithRejectedRows = 0;

    public function handle(BulkUserDataService $userData): int
    {
        $days = (int) $this->option('days');
        if ($days < 1) {
            $this->error('The --days option must be at least 1');

            return self::FAILURE;
        }

        $dryRun = (bool) $this->option('dry-run');
        $cutoff = now()->subDays($days);
        $files = $userData->purgeExpiredExports($dryRun);
        $this->jobsWithRejectedRows = 0;

        BulkImportJob::query()->withPurgeableData($cutoff)->select('id')->chunkById(100, function (Collection $jobs) use ($cutoff, $dryRun, &$files): void {
            foreach ($jobs as $job) {
                $files += DB::transaction(fn (): int => $this->purge($job->id, $cutoff, $dryRun));
            }
        });

        $this->info(($dryRun ? 'Would delete' : 'Deleted')." {$files} files and the rejected rows of {$this->jobsWithRejectedRows} jobs");

        return self::SUCCESS;
    }

    private function purge(int $jobId, CarbonInterface $cutoff, bool $dryRun): int
    {
        $job = BulkImportJob::query()->withPurgeableData($cutoff)->lockForUpdate()->find($jobId);
        if ($job === null) {
            return 0;
        }

        $old = $job->updated_at->lt($cutoff);
        $this->jobsWithRejectedRows += $old && $job->hasRejectedRows() ? 1 : 0;
        if ($dryRun) {
            return ($job->file_path !== null ? 1 : 0) + ($old && $job->error_file_path !== null ? 1 : 0);
        }

        if (! $old) {
            return $job->discardUpload();
        }

        $job->forgetRejectedRows();

        return $job->discardFiles();
    }
}
