<?php

namespace Tests\Integration\Webhooks;

use App\Models\User;
use App\Models\Webhook;
use App\Models\WebhookDelivery;
use App\Models\WebhookEvent;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class WebhookManagementTest extends IntegrationTestCase
{
    private User $admin;

    private Webhook $webhook;

    protected function setUp(): void
    {
        parent::setUp();

        $this->admin = $this->createApiOrganizationAdmin();
        $this->webhook = Webhook::factory()->create(['organization_id' => $this->admin->organization_id, 'is_active' => true]);
        $this->actingAsApiUserWithToken($this->admin);
    }

    #[Test]
    public function it_updates_a_webhook(): void
    {
        $this->putJson("/api/v1/webhooks/{$this->webhook->id}", ['name' => 'Renamed', 'timeout_seconds' => 12, 'custom_headers' => ['X-Shop' => 'one']])
            ->assertOk()
            ->assertJsonPath('data.name', 'Renamed')
            ->assertJsonPath('data.timeout_seconds', 12)
            ->assertJsonPath('data.custom_headers', ['X-Shop' => 'one']);

        $this->assertSame('Renamed', $this->webhook->fresh()->name);
    }

    #[Test]
    public function it_deletes_a_webhook(): void
    {
        $this->deleteJson("/api/v1/webhooks/{$this->webhook->id}")->assertNoContent();

        $this->assertSoftDeleted($this->webhook);
    }

    #[Test]
    public function it_disables_and_enables_a_webhook(): void
    {
        $this->postJson("/api/v1/webhooks/{$this->webhook->id}/disable")->assertOk()->assertJsonPath('data.is_active', false);
        $this->assertFalse($this->webhook->fresh()->is_active);

        $this->postJson("/api/v1/webhooks/{$this->webhook->id}/enable")->assertOk()->assertJsonPath('data.is_active', true);
        $this->assertTrue($this->webhook->fresh()->is_active);
    }

    #[Test]
    public function it_counts_the_deliveries_of_a_webhook(): void
    {
        WebhookDelivery::factory()->count(3)->create(['webhook_id' => $this->webhook->id, 'request_duration_ms' => 200]);
        WebhookDelivery::factory()->failed()->create(['webhook_id' => $this->webhook->id]);

        $this->getJson("/api/v1/webhooks/{$this->webhook->id}/stats")
            ->assertOk()
            ->assertJsonPath('data.total_deliveries', 4)
            ->assertJsonPath('data.failed_deliveries', 1)
            ->assertJsonPath('data.success_rate', 75);
    }

    #[Test]
    #[DataProvider('retryRoutes')]
    public function it_sends_a_failed_delivery_again(string $route): void
    {
        Http::fake(['*' => Http::response('ok')]);
        $delivery = WebhookDelivery::factory()->failed()->create(['webhook_id' => $this->webhook->id, 'attempt_number' => 1]);

        $this->postJson(sprintf($route, $delivery->id))->assertOk()->assertJsonPath('data.status', 'success');

        Http::assertSentCount(1);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function retryRoutes(): array
    {
        return ['deliveries' => ['/api/v1/webhook-deliveries/%d/retry'], 'webhooks' => ['/api/v1/webhooks/deliveries/%d/retry']];
    }

    #[Test]
    public function it_lists_the_event_types_flat_and_grouped(): void
    {
        WebhookEvent::query()->delete();
        foreach (['user.created' => 'user', 'user.deleted' => 'user', 'auth.login' => 'auth'] as $name => $category) {
            WebhookEvent::create(['name' => $name, 'category' => $category, 'description' => $name, 'is_active' => true, 'version' => '1.0']);
        }

        $flat = $this->getJson('/api/v1/webhooks/events')->assertOk()->json('data');
        $grouped = $this->getJson('/api/v1/webhook-events/grouped')->assertOk()->json('data');

        $this->assertEqualsCanonicalizing(['user.created', 'user.deleted', 'auth.login'], array_column($flat, 'name'));
        $this->assertSame(['auth' => ['auth.login'], 'user' => ['user.created', 'user.deleted']], array_map(
            fn (array $events): array => array_column($events, 'name'),
            array_column($grouped, 'events', 'category'),
        ));
    }
}
