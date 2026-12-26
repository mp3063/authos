<?php

namespace App\Observers;

use App\Events\OrganizationSettingsChangedEvent;
use App\Events\OrganizationUpdatedEvent;
use App\Jobs\RevokeCredentialsForOrganizationMfaJob;
use App\Jobs\RevokeOrganizationMemberCredentialsJob;
use App\Models\Application;
use App\Models\Organization;
use App\Models\User;
use App\Services\CacheInvalidationService;
use App\Services\OAuth\ApplicationClientSync;
use App\Services\OAuth\ApplicationOrigins;
use Illuminate\Support\Arr;

class OrganizationObserver
{
    protected CacheInvalidationService $cacheInvalidationService;

    public function __construct(CacheInvalidationService $cacheInvalidationService, private ApplicationClientSync $clientSync, private ApplicationOrigins $origins)
    {
        $this->cacheInvalidationService = $cacheInvalidationService;
    }

    /**
     * Handle the Organization "created" event.
     */
    public function created(Organization $organization): void
    {
        $organization->setupDefaultRoles();

        $this->cacheInvalidationService->invalidateOrganizationCaches($organization->id);
    }

    /**
     * Handle the Organization "updated" event.
     */
    public function updated(Organization $organization): void
    {
        $this->cacheInvalidationService->invalidateOrganizationCaches($organization->id);

        if ($organization->requiresMfa() && ! $organization->newInstance(['settings' => $organization->getOriginal('settings')])->requiresMfa()) {
            RevokeCredentialsForOrganizationMfaJob::dispatch($organization)->afterCommit();
        }

        if ($organization->wasChanged('is_active')) {
            $this->syncApplications($organization);
        }

        if ($organization->wasChanged('is_active') && ! $organization->is_active) {
            RevokeOrganizationMemberCredentialsJob::dispatch($organization)->afterCommit();
        }

        OrganizationUpdatedEvent::dispatch($organization);

        $changedSettings = $this->changedSettings($organization);

        if ($changedSettings !== []) {
            OrganizationSettingsChangedEvent::dispatch($organization, $changedSettings);
        }
    }

    /**
     * @return array<int, int|string>
     */
    private function changedSettings(Organization $organization): array
    {
        // PostgreSQL stores the keys of a JSON object in its own order.
        [$before, $after] = array_map(
            fn (mixed $settings): array => Arr::sortRecursive(Arr::except((array) $settings, 'security.last_pruned_at')),
            [$organization->getOriginal('settings'), $organization->settings],
        );

        return array_values(array_filter(
            array_keys($before + $after),
            fn (int|string $key): bool => ($before[$key] ?? null) !== ($after[$key] ?? null),
        ));
    }

    public function deleting(Organization $organization): void
    {
        if ($organization->isForceDeleting()) {
            $organization->applications()->eachById(fn (Application $application) => $application->delete());
        }
    }

    public function forceDeleting(Organization $organization): void
    {
        User::withTrashed()->where('organization_id', $organization->id)->where('is_active', true)->eachById(function (User $user) {
            if (! $user->isSuperAdmin()) {
                $user->update(['is_active' => false]);
            }
        });

        // PostgreSQL refuses to clear the organization and the import job of a user in one cascade.
        User::withTrashed()->where('organization_id', $organization->id)->whereNotNull('bulk_import_job_id')->toBase()->update(['bulk_import_job_id' => null]);
    }

    public function restored(Organization $organization): void
    {
        $this->syncApplications($organization);
    }

    private function syncApplications(Organization $organization): void
    {
        $organization->applications()->each(fn (Application $application) => $this->clientSync->sync($application));
        $this->origins->forget();
    }

    /**
     * Handle the Organization "deleted" event.
     */
    public function deleted(Organization $organization): void
    {
        if (! $organization->isForceDeleting()) {
            $this->syncApplications($organization);
        }

        RevokeOrganizationMemberCredentialsJob::dispatch($organization)->afterCommit();

        $this->cacheInvalidationService->invalidateOrganizationCaches($organization->id);
    }

    /**
     * Handle the Organization "force deleted" event.
     */
    public function forceDeleted(Organization $organization): void
    {
        $this->cacheInvalidationService->invalidateOrganizationCaches($organization->id);
    }
}
