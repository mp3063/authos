<?php

namespace App\Models;

use App\Models\Concerns\HasSessionLifecycle;
use App\Models\Concerns\HasSessionTokens;
use App\Services\CacheInvalidationService;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\MassPrunable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Str;

/**
 * @property array<string, mixed>|null $metadata
 */
class SSOSession extends Model
{
    use HasFactory;
    use HasSessionLifecycle;
    use HasSessionTokens;
    use MassPrunable;

    private const array PLAIN_TOKEN_KEYS = ['access_token', 'refresh_token', 'id_token'];

    protected $table = 'sso_sessions';

    protected $fillable = [
        'user_id',
        'application_id',
        'session_token',
        'refresh_token',
        'external_session_id',
        'ip_address',
        'user_agent',
        'expires_at',
        'last_activity_at',
        'logged_out_at',
        'logged_out_by',
        'metadata',
    ];

    protected function casts(): array
    {
        return [
            'expires_at' => 'datetime',
            'last_activity_at' => 'datetime',
            'logged_out_at' => 'datetime',
            'metadata' => 'array',
        ];
    }

    protected static function boot(): void
    {
        parent::boot();

        static::creating(function ($session) {
            if (empty($session->session_token)) {
                $session->session_token = Str::random(64);
            }
            if (empty($session->refresh_token)) {
                $session->refresh_token = Str::random(64);
            }
            if (empty($session->last_activity_at)) {
                $session->last_activity_at = now();
            }
        });

        static::updated(function (SSOSession $session): void {
            if ($session->wasChanged('logged_out_at')) {
                app(CacheInvalidationService::class)->invalidateOrganizationCaches($session->user()->value('organization_id'));
            }
        });
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function application(): BelongsTo
    {
        return $this->belongsTo(Application::class);
    }

    public function loggedOutBy(): BelongsTo
    {
        return $this->belongsTo(User::class, 'logged_out_by');
    }

    /**
     * Scope: Active sessions
     */
    public function scopeActive(Builder $query): Builder
    {
        return $query->where('expires_at', '>', now())
            ->whereNull('logged_out_at')
            ->whereNull('metadata->pending');
    }

    /**
     * Scope: Sessions started by an SSO initiate and not yet issued by a callback
     */
    public function scopePending(Builder $query): Builder
    {
        return $query->whereNotNull('metadata->pending');
    }

    /**
     * @return Builder<SSOSession>
     */
    public function prunable(): Builder
    {
        return self::query()->pending()->where('expires_at', '<=', now()->subDay());
    }

    public function isPending(): bool
    {
        return isset($this->metadata['pending']);
    }

    /**
     * Scope: Expired sessions
     */
    public function scopeExpired(Builder $query): Builder
    {
        return $query->where('expires_at', '<=', now());
    }

    /**
     * Scope: Sessions for specific user
     */
    public function scopeForUser(Builder $query, int $userId): Builder
    {
        return $query->where('user_id', $userId);
    }

    /**
     * Scope: Sessions for specific application
     */
    public function scopeForApplication(Builder $query, int $applicationId): Builder
    {
        return $query->where('application_id', $applicationId);
    }

    /**
     * Plain keys are what a release before the encryption wrote.
     *
     * @return array<string, string>
     */
    public function upstreamTokens(): array
    {
        $plain = array_filter(Arr::only($this->metadata ?? [], self::PLAIN_TOKEN_KEYS), is_string(...));
        $encrypted = $this->metadata['upstream_tokens'] ?? null;

        if (! is_string($encrypted)) {
            return $plain;
        }

        try {
            return [...$plain, ...(json_decode(Crypt::decryptString($encrypted), true) ?: [])];
        } catch (DecryptException) {
            return $plain;
        }
    }

    /**
     * Get the metadata with the given upstream IdP tokens merged in, encrypted
     *
     * @param  array<string, ?string>  $tokens
     * @return array<string, mixed>
     */
    public function withUpstreamTokens(array $tokens): array
    {
        return [
            ...Arr::except($this->metadata ?? [], self::PLAIN_TOKEN_KEYS),
            'upstream_tokens' => Crypt::encryptString(json_encode([...$this->upstreamTokens(), ...array_filter($tokens)], JSON_THROW_ON_ERROR)),
        ];
    }

    /**
     * Get device information from metadata
     */
    public function getDeviceInfo(): array
    {
        $metadata = $this->metadata ?? [];

        return [
            'device' => $metadata['device'] ?? $metadata['device_type'] ?? 'unknown',
            'browser' => $metadata['browser'] ?? 'unknown',
            'platform' => $metadata['platform'] ?? $metadata['os'] ?? 'unknown',
        ];
    }

    /**
     * Get location information from metadata
     */
    public function getLocationInfo(): array
    {
        $metadata = $this->metadata ?? [];
        $location = $metadata['location'] ?? [];

        return [
            'country' => $location['country'] ?? $metadata['country'] ?? null,
            'city' => $location['city'] ?? $metadata['city'] ?? null,
            'region' => $location['region'] ?? $metadata['region'] ?? null,
            'timezone' => $location['timezone'] ?? $metadata['timezone'] ?? null,
        ];
    }

    /**
     * Check if session is suspicious
     */
    public function isSuspicious(): bool
    {
        $metadata = $this->metadata ?? [];

        // Check for explicit suspicious flags or risk factors
        if (isset($metadata['suspicious_flags']) && count($metadata['suspicious_flags']) > 0) {
            return true;
        }

        if (isset($metadata['risk_factors']) && count($metadata['risk_factors']) > 0) {
            return true;
        }

        // Check risk score
        if (isset($metadata['risk_score']) && $metadata['risk_score'] > 70) {
            return true;
        }

        // Check for rapid IP changes (basic check)
        if (isset($metadata['ip_history']) && count($metadata['ip_history']) > 5) {
            return true;
        }

        return false;
    }

    public function refresh(): string
    {
        $this->updateLastActivity();

        return $this->generateNewRefreshToken();
    }

    /**
     * Cleanup expired sessions
     */
    public static function cleanupExpired(): int
    {
        /** @var int $deleted */
        $deleted = static::expired()->delete();

        return $deleted;
    }
}
