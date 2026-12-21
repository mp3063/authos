<?php

namespace App\Observers;

use App\Events\ApplicationCreatedEvent;
use App\Events\ApplicationDeletedEvent;
use App\Events\ApplicationUpdatedEvent;
use App\Models\Application;
use App\Services\CacheInvalidationService;
use App\Services\OAuth\ApplicationClientSync;
use App\Services\OAuth\ApplicationOrigins;
use Illuminate\Support\Str;
use LogicException;

class ApplicationObserver
{
    private const array CLIENT_ATTRIBUTES = ['name', 'organization_id', 'redirect_uris', 'is_active', 'allowed_grant_types', 'scopes', 'settings'];

    protected CacheInvalidationService $cacheInvalidationService;

    public function __construct(CacheInvalidationService $cacheInvalidationService, private ApplicationClientSync $clientSync, private ApplicationOrigins $origins)
    {
        $this->cacheInvalidationService = $cacheInvalidationService;
    }

    public function saving(Application $application): void
    {
        if ($application->isPublicClient()) {
            $application->settings = array_merge($application->settings ?? [], ['require_pkce' => true]);
            $application->client_secret = null;
            $application->plainSecret = null;
        }
    }

    public function updating(Application $application): void
    {
        $application->client_secret = null;

        $originalType = $application->getOriginal('settings')['client_type'] ?? 'confidential';

        if ($originalType !== ($application->settings['client_type'] ?? 'confidential')) {
            throw new LogicException('The client type of an application cannot change after creation.');
        }
    }

    public function creating(Application $application): void
    {
        $plainSecret = $application->isPublicClient() ? null : ($application->client_secret ?: Str::random(64));

        $client = $this->clientSync->create($application, $plainSecret);

        $application->client_id = $client->id;
        $application->passport_client_id = $client->id;
        $application->client_secret = null;
        $application->plainSecret = $plainSecret;
    }

    /**
     * Handle the Application "created" event.
     */
    public function created(Application $application): void
    {
        $this->origins->forget();

        $this->cacheInvalidationService->invalidateEndpointCaches('/api/applications');

        if ($application->organization_id) {
            $this->cacheInvalidationService->invalidateOrganizationCaches($application->organization_id);
        }

        ApplicationCreatedEvent::dispatch($application);
    }

    /**
     * Handle the Application "updated" event.
     */
    public function updated(Application $application): void
    {
        $this->origins->forget();

        if ($application->wasChanged(self::CLIENT_ATTRIBUTES)) {
            $this->clientSync->sync($application);
        }

        $this->cacheInvalidationService->invalidateApplicationCaches(
            $application->id,
            $application->organization_id
        );
        $this->cacheInvalidationService->invalidateEndpointCaches('/api/applications');

        // If organization changed, invalidate both organizations
        if ($application->wasChanged('organization_id')) {
            if ($application->getOriginal('organization_id')) {
                $this->cacheInvalidationService->invalidateOrganizationCaches(
                    $application->getOriginal('organization_id')
                );
            }
        }

        ApplicationUpdatedEvent::dispatch($application);
    }

    public function deleting(Application $application): void
    {
        $this->clientSync->delete($application);
    }

    /**
     * Handle the Application "deleted" event.
     */
    public function deleted(Application $application): void
    {
        $this->origins->forget();

        $this->cacheInvalidationService->invalidateApplicationCaches(
            $application->id,
            $application->organization_id
        );
        $this->cacheInvalidationService->invalidateEndpointCaches('/api/applications');

        if ($application->organization_id) {
            $this->cacheInvalidationService->invalidateOrganizationCaches($application->organization_id);
        }

        ApplicationDeletedEvent::dispatch($application);
    }
}
