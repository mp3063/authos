<?php

namespace App\Observers;

use App\Models\Webhook;
use App\Services\CacheInvalidationService;
use Illuminate\Support\Arr;

class WebhookObserver
{
    private const array DELIVERY_ATTRIBUTES = ['delivery_stats', 'last_delivered_at', 'last_failed_at', 'failure_count', 'consecutive_failures', 'updated_at'];

    public function __construct(private readonly CacheInvalidationService $caches) {}

    public function created(Webhook $webhook): void
    {
        $this->caches->invalidateOrganizationCaches($webhook->organization_id);
    }

    public function updated(Webhook $webhook): void
    {
        if (Arr::except($webhook->getChanges(), self::DELIVERY_ATTRIBUTES) !== []) {
            $this->caches->invalidateOrganizationCaches($webhook->organization_id);
        }
    }

    public function deleted(Webhook $webhook): void
    {
        $this->caches->invalidateOrganizationCaches($webhook->organization_id);
    }
}
