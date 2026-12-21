<?php

namespace Tests\Integration\Webhooks;

use App\Events\ApplicationCreatedEvent;
use App\Events\ApplicationUpdatedEvent;
use App\Models\Application;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class ApplicationWebhookPayloadTest extends IntegrationTestCase
{
    #[Test]
    public function it_sends_the_application_client_type_in_the_webhook_payload(): void
    {
        $public = Application::factory()->create(['settings' => ['client_type' => 'public']]);
        $confidential = Application::factory()->create();

        foreach ([ApplicationCreatedEvent::class, ApplicationUpdatedEvent::class] as $event) {
            $this->assertSame('public', (new $event($public))->getPayload()['data']['type']);
            $this->assertSame('confidential', (new $event($confidential))->getPayload()['data']['type']);
        }
    }
}
