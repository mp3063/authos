<?php

namespace App\Console\Commands;

use App\Models\AuthenticationLog;
use App\Models\User;
use Carbon\CarbonInterface;
use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;

class PurgeUnconfirmedUsers extends Command
{
    protected $signature = 'users:purge-unconfirmed
                            {--days=30 : Keep the accounts created within this many days}
                            {--dry-run : Report what would be deleted without writing}';

    protected $description = 'Delete accounts of people who signed up and never confirmed their email';

    public function handle(): int
    {
        $days = (int) $this->option('days');
        if ($days < 1) {
            $this->error('The --days option must be at least 1');

            return self::FAILURE;
        }

        $dryRun = (bool) $this->option('dry-run');
        $cutoff = now()->subDays($days);
        $deleted = 0;

        $this->neverConfirmed($cutoff)->select('id')->chunkById(100, function (Collection $users) use ($cutoff, $dryRun, &$deleted): void {
            foreach ($users as $user) {
                $deleted += $dryRun || DB::transaction(fn (): bool => $this->purge($user->id, $cutoff)) ? 1 : 0;
            }
        });

        $this->info(($dryRun ? 'Would delete' : 'Deleted')." {$deleted} accounts");

        return self::SUCCESS;
    }

    /**
     * @return Builder<User>
     */
    private function neverConfirmed(CarbonInterface $cutoff): Builder
    {
        return User::query()->where('must_confirm_email', true)->whereNull('email_verified_at')->where('created_at', '<', $cutoff);
    }

    private function purge(int $userId, CarbonInterface $cutoff): bool
    {
        $user = $this->neverConfirmed($cutoff)->lockForUpdate()->find($userId);
        if ($user === null) {
            return false;
        }

        AuthenticationLog::query()->where('user_id', $user->id)->update(['user_id' => null]);
        $user->notifications()->delete();

        return (bool) $user->forceDelete();
    }
}
