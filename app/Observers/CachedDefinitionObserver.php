<?php

namespace App\Observers;

use App\Models\Permission;
use App\Models\Role;
use App\Services\CacheInvalidationService;

class CachedDefinitionObserver
{
    public function __construct(private readonly CacheInvalidationService $caches) {}

    public function saved(Role|Permission $definition): void
    {
        $this->caches->invalidateDefinitionCaches($definition->getAttribute('organization_id'));
    }

    public function deleted(Role|Permission $definition): void
    {
        $this->caches->invalidateDefinitionCaches($definition->getAttribute('organization_id'));
    }
}
