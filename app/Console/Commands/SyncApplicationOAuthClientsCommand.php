<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Models\Application;
use App\Services\OAuth\ApplicationClientSync;
use Illuminate\Console\Command;
use Illuminate\Support\Str;
use Laravel\Passport\Passport;

class SyncApplicationOAuthClientsCommand extends Command
{
    protected $signature = 'oauth:sync-application-clients {--dry-run : Report what would change without writing anything}';

    protected $description = 'Point every application at its own Passport client';

    public function handle(ApplicationClientSync $sync): int
    {
        $dryRun = (bool) $this->option('dry-run');
        $changed = 0;

        Application::withoutGlobalScopes()->orderBy('id')->each(function (Application $application) use ($sync, $dryRun, &$changed): void {
            $client = $application->passport_client_id
                ? Passport::client()->newQuery()->find($application->passport_client_id)
                : null;

            if ($client !== null) {
                if ($application->client_id !== $client->id) {
                    $changed++;
                }

                if (! $dryRun) {
                    $application->forceFill(['client_id' => $client->id])->saveQuietly();
                    $sync->sync($application);
                }

                return;
            }

            $changed++;

            if (! $application->isPublicClient()) {
                $this->line("Application {$application->id} ({$application->name}) needs its secret re-issued");
            }

            if ($dryRun) {
                return;
            }

            $secret = $application->isPublicClient() ? null : Str::random(64);
            $created = $sync->create($application, $secret);
            $application->forceFill(['client_id' => $created->id, 'passport_client_id' => $created->id])->saveQuietly();
        });

        $this->info(($dryRun ? 'Would update' : 'Updated')." {$changed} applications");

        return self::SUCCESS;
    }
}
