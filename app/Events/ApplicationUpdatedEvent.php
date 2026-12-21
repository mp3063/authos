<?php

namespace App\Events;

use App\Models\Application;
use Illuminate\Broadcasting\InteractsWithSockets;
use Illuminate\Contracts\Events\ShouldDispatchAfterCommit;
use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;

class ApplicationUpdatedEvent implements ShouldDispatchAfterCommit
{
    use Dispatchable, InteractsWithSockets, SerializesModels;

    public function __construct(
        public Application $application
    ) {}

    public function getEventType(): string
    {
        return 'application.updated';
    }

    public function getPayload(): array
    {
        return [
            'event' => $this->getEventType(),
            'data' => [
                'id' => $this->application->id,
                'name' => $this->application->name,
                'organization_id' => $this->application->organization_id,
                'type' => $this->application->isPublicClient() ? 'public' : 'confidential',
                'updated_at' => $this->application->updated_at instanceof \DateTimeInterface
                    ? $this->application->updated_at->toIso8601String()
                    : $this->application->updated_at,
            ],
            'timestamp' => now()->toIso8601String(),
            'organization_id' => $this->application->organization_id,
        ];
    }
}
