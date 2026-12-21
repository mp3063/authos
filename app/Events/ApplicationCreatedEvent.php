<?php

namespace App\Events;

use App\Models\Application;
use Illuminate\Broadcasting\InteractsWithSockets;
use Illuminate\Contracts\Events\ShouldDispatchAfterCommit;
use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;

class ApplicationCreatedEvent implements ShouldDispatchAfterCommit
{
    use Dispatchable, InteractsWithSockets, SerializesModels;

    public function __construct(
        public Application $application
    ) {}

    public function getEventType(): string
    {
        return 'application.created';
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
                'created_at' => $this->application->created_at instanceof \DateTimeInterface
                    ? $this->application->created_at->toIso8601String()
                    : $this->application->created_at,
            ],
            'timestamp' => now()->toIso8601String(),
            'organization_id' => $this->application->organization_id,
        ];
    }
}
