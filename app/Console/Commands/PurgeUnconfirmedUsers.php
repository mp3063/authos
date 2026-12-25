<?php

namespace App\Console\Commands;

use App\Models\AccountLockout;
use App\Models\AuthenticationLog;
use App\Models\SecurityIncident;
use App\Models\User;
use App\Services\Auth\EmailConfirmation;
use Carbon\CarbonInterface;
use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Throwable;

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
        $failed = 0;

        $this->neverConfirmed($cutoff)->select('id')->chunkById(100, function (Collection $users) use ($cutoff, $dryRun, &$deleted, &$failed): void {
            foreach ($users as $user) {
                try {
                    $deleted += $dryRun || DB::transaction(fn (): bool => $this->purge($user->id, $cutoff)) ? 1 : 0;
                } catch (Throwable $e) {
                    report($e);
                    $failed++;
                }
            }
        });

        $this->info(($dryRun ? 'Would delete' : 'Deleted')." {$deleted} accounts");

        if ($failed > 0) {
            $this->error("{$failed} accounts could not be deleted");
        }

        return $failed > 0 ? self::FAILURE : self::SUCCESS;
    }

    /**
     * @return Builder<User>
     */
    private function neverConfirmed(CarbonInterface $cutoff): Builder
    {
        $hasValidLink = AuthenticationLog::query()->select('user_id')
            ->whereNotNull('user_id')
            ->where('event', EmailConfirmation::ERROR)
            ->where('created_at', '>=', now()->subHours(EmailConfirmation::LINK_HOURS));

        return User::query()
            ->where('must_confirm_email', true)
            ->whereNull('email_verified_at')
            ->where('created_at', '<', $cutoff)
            ->whereNotIn('id', $hasValidLink);
    }

    private function purge(int $userId, CarbonInterface $cutoff): bool
    {
        $user = $this->neverConfirmed($cutoff)->lockForUpdate()->find($userId);
        if ($user === null) {
            return false;
        }

        foreach ([AuthenticationLog::class, SecurityIncident::class, AccountLockout::class] as $trace) {
            $trace::query()->where('user_id', $user->id)->update(['user_id' => null]);
        }

        $user->notifications()->delete();

        return (bool) $user->forceDelete();
    }
}
