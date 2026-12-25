<?php

namespace Tests\Integration\Webhooks;

use App\Enums\WebhookDeliveryStatus;
use App\Jobs\RetryWebhookDeliveryJob;
use App\Models\Organization;
use App\Models\User;
use App\Models\Webhook;
use App\Models\WebhookDelivery;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Queue;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class WebhookAnswerRecordingTest extends IntegrationTestCase
{
    private Organization $organization;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create();
        Webhook::factory()->create(['organization_id' => $this->organization->id, 'url' => 'https://example.com/webhook', 'events' => ['user.created'], 'timeout_seconds' => 5]);
    }

    /**
     * @param  array<string, string>  $headers
     */
    #[Test]
    #[DataProvider('answers')]
    public function an_accepted_event_is_sent_once_whatever_the_answer_looks_like(string $body, array $headers, string $stored): void
    {
        Http::fake(['example.com/*' => Http::response($body, 200, $headers)]);

        $this->triggerTheEvent();

        Http::assertSentCount(1);
        $delivery = WebhookDelivery::sole();
        $this->assertSame([WebhookDeliveryStatus::SUCCESS, 200, 1, null], [$delivery->status, $delivery->http_status_code, $delivery->attempt_number, $delivery->error_message]);
        $this->assertSame($stored, $delivery->response_body);
        $this->assertSame(isset($headers['X-Server']) ? ['caf?'] : null, $delivery->response_headers['X-Server'] ?? null);
    }

    /**
     * @return array<string, array{string, array<string, string>, string}>
     */
    public static function answers(): array
    {
        return [
            'header that is not utf-8' => ['ok', ['X-Server' => "caf\xe9"], 'ok'],
            'body that is not utf-8' => ["caf\xe9", [], 'caf?'],
            'body with a null character' => ["a\0b", [], 'ab'],
            'body cut inside a character' => [str_repeat('a', 9999).'č', [], str_repeat('a', 9999)],
        ];
    }

    #[Test]
    #[TestWith([503])]
    #[TestWith([400])]
    public function a_refused_event_is_recorded_and_retried_at_most_once_per_attempt(int $status): void
    {
        Queue::fake([RetryWebhookDeliveryJob::class]);
        Http::fake(['example.com/*' => Http::response("caf\xe9".str_repeat('a', 20000), $status)]);

        $this->triggerTheEvent();

        Http::assertSentCount(1);
        $delivery = WebhookDelivery::sole();
        $this->assertSame([$status === 503 ? WebhookDeliveryStatus::RETRYING : WebhookDeliveryStatus::FAILED, $status], [$delivery->status, $delivery->http_status_code]);
        $this->assertSame('caf?'.str_repeat('a', 9996), $delivery->error_message);
        Queue::assertPushed(RetryWebhookDeliveryJob::class, $status === 503 ? 1 : 0);
    }

    #[Test]
    public function a_connection_error_that_is_not_utf8_is_recorded(): void
    {
        Queue::fake([RetryWebhookDeliveryJob::class]);
        Http::fake(['example.com/*' => fn () => throw new ConnectionException("caf\xe9")]);

        $this->triggerTheEvent();

        $this->assertSame([WebhookDeliveryStatus::RETRYING, 0, 'caf?'], [WebhookDelivery::sole()->status, WebhookDelivery::sole()->http_status_code, WebhookDelivery::sole()->error_message]);
    }

    #[Test]
    #[TestWith([200])]
    #[TestWith([400])]
    public function an_event_is_not_sent_again_when_the_answer_cannot_be_recorded(int $status): void
    {
        Http::fake(['example.com/*' => Http::response('ok', $status)]);
        WebhookDelivery::updating(fn (WebhookDelivery $delivery) => $delivery->isDirty('http_status_code') ? throw new RuntimeException('database gone') : null);

        $this->triggerTheEvent();

        Http::assertSentCount(1);
    }

    private function triggerTheEvent(): void
    {
        User::factory()->create(['organization_id' => $this->organization->id]);
    }
}
