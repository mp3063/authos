<?php

namespace App\Models;

use App\Enums\WebhookDeliveryStatus;
use App\Models\Concerns\HasDeliveryRetries;
use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class WebhookDelivery extends Model
{
    use HasDeliveryRetries;
    use HasFactory;

    private const int MAX_TEXT_BYTES = 10000;

    protected $fillable = [
        'webhook_id',
        'event_type',
        'payload',
        'status',
        'http_status_code',
        'response_body',
        'response_headers',
        'error_message',
        'attempt_number',
        'max_attempts',
        'next_retry_at',
        'signature',
        'request_duration_ms',
        'sent_at',
        'completed_at',
    ];

    protected function casts(): array
    {
        return [
            'payload' => 'array',
            'response_headers' => 'array',
            'http_status_code' => 'integer',
            'attempt_number' => 'integer',
            'max_attempts' => 'integer',
            'request_duration_ms' => 'integer',
            'next_retry_at' => 'datetime',
            'sent_at' => 'datetime',
            'completed_at' => 'datetime',
            'status' => WebhookDeliveryStatus::class,
        ];
    }

    /**
     * Relationships
     */
    public function webhook(): BelongsTo
    {
        return $this->belongsTo(Webhook::class);
    }

    /**
     * Scopes
     */
    public function scopePending($query)
    {
        return $query->where('status', WebhookDeliveryStatus::PENDING);
    }

    public function scopeSuccessful($query)
    {
        return $query->where('status', WebhookDeliveryStatus::SUCCESS);
    }

    public function scopeFailed($query)
    {
        return $query->where('status', WebhookDeliveryStatus::FAILED);
    }

    public function scopeEventType($query, string $eventType)
    {
        return $query->where('event_type', $eventType);
    }

    /**
     * Helper Methods
     */
    public function isSuccessful(): bool
    {
        return $this->status === WebhookDeliveryStatus::SUCCESS;
    }

    public function isFailed(): bool
    {
        return $this->status === WebhookDeliveryStatus::FAILED;
    }

    public function markAsSending(): void
    {
        $this->update([
            'status' => WebhookDeliveryStatus::SENDING,
            'sent_at' => now(),
        ]);
    }

    public function markAsSuccess(int $httpStatus, string $responseBody, array $headers, int $durationMs): void
    {
        $this->update([
            'status' => WebhookDeliveryStatus::SUCCESS,
            'http_status_code' => $httpStatus,
            'response_body' => $responseBody,
            'response_headers' => array_map(fn (array $values): array => array_map(mb_scrub(...), $values), $headers),
            'request_duration_ms' => $durationMs,
            'completed_at' => now(),
            'error_message' => null,
        ]);
    }

    public function markAsFailed(int $httpStatus, string $error, ?string $responseBody = null): void
    {
        $this->update([
            'status' => WebhookDeliveryStatus::FAILED,
            'http_status_code' => $httpStatus,
            'error_message' => $error,
            'response_body' => $responseBody,
            'completed_at' => now(),
        ]);
    }

    /**
     * @return Attribute<string|null, string|null>
     */
    protected function responseBody(): Attribute
    {
        return Attribute::set(fn (?string $body): ?string => $body ? self::storable($body) : null);
    }

    /**
     * @return Attribute<string|null, string|null>
     */
    protected function errorMessage(): Attribute
    {
        return Attribute::set(fn (?string $message): ?string => $message === null ? null : self::storable($message));
    }

    /**
     * PostgreSQL refuses text that is not UTF-8 or contains a null character.
     */
    private static function storable(string $text): string
    {
        return str_replace("\0", '', mb_scrub(mb_strcut($text, 0, self::MAX_TEXT_BYTES)));
    }
}
