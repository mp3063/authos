<?php

namespace App\Observers;

use App\Models\Role;
use App\Models\Webhook;
use App\Services\CacheInvalidationService;

class CachedModelObserver
{
    public function __construct(private readonly CacheInvalidationService $caches) {}

    public function saved(Role|Webhook $model): void
    {
        $this->caches->invalidateOrganizationCaches($model->organization_id);
    }

    public function deleted(Role|Webhook $model): void
    {
        $this->caches->invalidateOrganizationCaches($model->organization_id);
    }
}
