<?php

namespace App\Services;

use App\Enums\WebhookDeliveryStatus;
use App\Jobs\DeliverWebhookJob;
use App\Jobs\RetryWebhookDeliveryJob;
use App\Models\Webhook;
use App\Models\WebhookDelivery;
use App\Notifications\WebhookAutoDisabledNotification;
use Exception;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\RequestException;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Http;

class WebhookDeliveryService extends BaseService
{
    public const string INTERNAL_ERROR = 'Internal error during delivery';

    public function __construct(
        protected WebhookSignatureService $signatureService
    ) {}

    /**
     * Create and deliver a webhook
     */
    public function deliverWebhook(Webhook $webhook, array $payload, string $eventType = 'test.event'): object
    {
        // Create delivery record
        $delivery = WebhookDelivery::create([
            'webhook_id' => $webhook->id,
            'event_type' => $eventType,
            'payload' => $payload,
            'status' => WebhookDeliveryStatus::PENDING,
            'attempt_number' => 1,
            'max_attempts' => 6,
            'signature' => '',
        ]);

        // Deliver
        $success = $this->deliver($delivery);

        // Refresh delivery to get updated values
        $delivery->refresh();

        // Return standardized response
        return (object) [
            'success' => $success,
            'status' => $delivery->status->value,
            'response_status' => $delivery->http_status_code,
            'delivery_id' => $delivery->id,
        ];
    }

    /**
     * Deliver a webhook
     */
    public function deliver(WebhookDelivery $delivery): bool
    {
        try {
            $webhook = $delivery->webhook;

            // Check if webhook is still active
            if (! $webhook->is_active) {
                $this->logAction('webhook_delivery_skipped_inactive', [
                    'delivery_id' => $delivery->id,
                    'webhook_id' => $webhook->id,
                ]);

                return false;
            }

            // Mark as sending
            $delivery->markAsSending();

            // Generate signature
            $timestamp = time();
            $payloadJson = json_encode($delivery->payload);
            $signature = $this->signatureService->generateSignature(
                $payloadJson,
                $webhook->decrypted_secret,
                $timestamp
            );

            // Store signature
            $delivery->update(['signature' => $signature]);

            // Build headers
            $headers = $this->signatureService->buildHeaders($delivery, $signature, $timestamp);

            // Send HTTP request with timeout
            $startTime = microtime(true);

            $response = Http::connectTimeout(5)
                ->timeout($webhook->timeout_seconds)
                ->withHeaders($headers)
                ->post($webhook->url, $delivery->payload);

            $durationMs = (int) ((microtime(true) - $startTime) * 1000);
        } catch (ConnectionException $e) {
            $this->handleException($e, 'webhook_delivery', [
                'delivery_id' => $delivery->id,
                'webhook_id' => $delivery->webhook_id,
            ]);

            $this->handleFailure($delivery, 0, $e->getMessage());

            return false;

        } catch (RequestException $e) {
            $this->handleException($e, 'webhook_delivery', [
                'delivery_id' => $delivery->id,
                'webhook_id' => $delivery->webhook_id,
            ]);

            $this->handleFailure($delivery, $e->getCode(), $e->getMessage());

            return false;

        } catch (Exception $e) {
            $this->handleException($e, 'webhook_delivery', [
                'delivery_id' => $delivery->id,
                'webhook_id' => $delivery->webhook_id,
            ]);

            $this->handleFailure($delivery, 500, self::INTERNAL_ERROR);

            return false;
        }

        $this->recordAnswer($delivery, $response, $durationMs);

        return $response->successful();
    }

    /**
     * The receiver has the event, so an error in here must not lead to another delivery.
     */
    private function recordAnswer(WebhookDelivery $delivery, Response $response, int $durationMs): void
    {
        try {
            if ($response->successful()) {
                $this->markSuccess($delivery, $response, $durationMs);
                $delivery->webhook->resetFailureCount();

                return;
            }

            $this->handleFailure($delivery, $response->status(), $response->body(), $durationMs);
        } catch (Exception $e) {
            $this->handleException($e, 'webhook_answer_recording', [
                'delivery_id' => $delivery->id,
                'webhook_id' => $delivery->webhook_id,
                'http_status' => $response->status(),
            ]);
        }
    }

    /**
     * Mark delivery as successful
     */
    protected function markSuccess($delivery, $response, int $durationMs): void
    {
        $delivery->markAsSuccess(
            $response->status(),
            $response->body(),
            $response->headers(),
            $durationMs
        );

        // Update webhook stats
        $webhook = $delivery->webhook;
        $webhook->updateDeliveryStats(true, $durationMs);
        $webhook->update(['last_delivered_at' => now()]);

        $this->logAction('webhook_delivery_success', [
            'delivery_id' => $delivery->id,
            'webhook_id' => $delivery->webhook_id,
            'duration_ms' => $durationMs,
        ]);
    }

    /**
     * Handle delivery failure
     */
    protected function handleFailure(
        WebhookDelivery $delivery,
        int $httpStatus,
        string $error,
        ?int $durationMs = null
    ): void {
        $webhook = $delivery->webhook;

        // Check if we should retry
        if ($this->shouldRetry($delivery, $httpStatus)) {
            // Mark as failed but will retry
            $delivery->update([
                'http_status_code' => $httpStatus,
                'error_message' => $error,
                'request_duration_ms' => $durationMs,
            ]);

            $this->scheduleRetry($delivery);

            // Increment failure count for retry
            $webhook->incrementFailureCount();

            // Update webhook stats for retrying delivery (only if we have response time)
            if ($durationMs !== null) {
                $webhook->updateDeliveryStats(false, $durationMs);
            }
        } else {
            // Mark as permanently failed
            $delivery->markAsFailed($httpStatus, $error);

            // Increment failure count for permanent failure
            $webhook->incrementFailureCount();

            // Update webhook stats (only if we have response time)
            if ($durationMs !== null) {
                $webhook->updateDeliveryStats(false, $durationMs);
            }

            $this->logAction('webhook_delivery_failed', [
                'delivery_id' => $delivery->id,
                'webhook_id' => $webhook->id,
                'http_status' => $httpStatus,
                'error' => $error,
            ]);
        }

        // Check if webhook should be auto-disabled (after incrementing failure count)
        $webhook->refresh();
        if ($webhook->shouldAutoDisable()) {
            $webhook->update([
                'is_active' => false,
                'disabled_at' => now(),
            ]);

            $this->logAction('webhook_auto_disabled', [
                'webhook_id' => $webhook->id,
                'failure_count' => $webhook->failure_count,
            ]);
        }
    }

    /**
     * Determine if delivery should be retried
     */
    protected function shouldRetry(WebhookDelivery $delivery, int $httpStatus): bool
    {
        // Don't retry if max attempts reached
        if ($delivery->hasReachedMaxAttempts()) {
            return false;
        }

        // Retry on network errors (0), timeouts (408), rate limits (429), and server errors (5xx)
        $retryableStatuses = [0, 408, 429, 500, 502, 503, 504];

        return in_array($httpStatus, $retryableStatuses) || $httpStatus >= 500;
    }

    /**
     * Schedule delivery retry
     */
    public function scheduleRetry(WebhookDelivery $delivery): void
    {
        $delayMinutes = $delivery->getRetryDelay();

        $delivery->scheduleRetry($delayMinutes);

        $this->logAction('webhook_delivery_retry_scheduled', [
            'delivery_id' => $delivery->id,
            'webhook_id' => $delivery->webhook_id,
            'attempt_number' => $delivery->attempt_number,
            'next_retry_at' => $delivery->next_retry_at,
            'delay_minutes' => $delayMinutes,
        ]);

        // Dispatch retry job
        RetryWebhookDeliveryJob::dispatch($delivery)
            ->delay(now()->addMinutes($delayMinutes));
    }

    /**
     * Move delivery to dead letter queue
     */
    public function moveToDeadLetter(WebhookDelivery $delivery): void
    {
        $delivery->update([
            'status' => WebhookDeliveryStatus::FAILED,
            'completed_at' => now(),
        ]);

        $this->logAction('webhook_delivery_dead_letter', [
            'delivery_id' => $delivery->id,
            'webhook_id' => $delivery->webhook_id,
            'attempt_number' => $delivery->attempt_number,
        ]);

        // Notify organization admins about dead letter delivery
        $webhook = $delivery->webhook;
        if ($webhook && $webhook->organization) {
            $admins = app(UserRoleService::class)->organizationMembersWithPermission($webhook->organization_id, 'webhooks.update');
            foreach ($admins as $admin) {
                $admin->notify(new WebhookAutoDisabledNotification($webhook, 'dead_letter'));
            }
        }
    }

    /**
     * Get delivery history for a webhook
     */
    public function getDeliveryHistory(Webhook $webhook, int $limit = 50): Collection
    {
        return WebhookDelivery::where('webhook_id', $webhook->id)
            ->latest()
            ->limit($limit)
            ->get();
    }

    /**
     * Get retryable deliveries
     */
    public function getRetryableDeliveries(): Collection
    {
        return WebhookDelivery::retryable()->get();
    }

    /**
     * Requeue failed delivery
     */
    public function requeueFailedDelivery(WebhookDelivery $delivery): void
    {
        if (! $delivery->canRetry()) {
            $this->logAction('webhook_delivery_requeue_failed', [
                'delivery_id' => $delivery->id,
                'reason' => 'max_attempts_reached',
            ]);

            return;
        }

        $delivery->update([
            'status' => WebhookDeliveryStatus::PENDING,
        ]);

        DeliverWebhookJob::dispatch($delivery);

        $this->logAction('webhook_delivery_requeued', [
            'delivery_id' => $delivery->id,
            'webhook_id' => $delivery->webhook_id,
        ]);
    }

    /**
     * Manually retry a delivery
     */
    public function retry(WebhookDelivery $delivery): WebhookDelivery
    {
        if (! $delivery->canRetry()) {
            return $delivery;
        }

        // Deliver the webhook
        $this->deliver($delivery);

        // Refresh and return
        $delivery->refresh();

        return $delivery;
    }
}
