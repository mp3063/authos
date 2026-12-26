<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class AuthenticationLog extends Model
{
    use HasFactory;

    public const array SUCCESSFUL_SIGN_INS = ['login_success', 'social_login_success', 'sso_login_success'];

    public const array FAILED_SIGN_INS = [
        'login_failed', 'login_blocked', 'panel_access_denied', 'failed_mfa', 'mfa_verification_failed', 'social_login_failed', 'sso_login_failed',
        'sso_callback_failed', 'sso_replay_attack', 'sso_session_expired', 'sso_token_exchange_failed',
        'sso_connection_timeout', 'sso_config_missing', 'sso_http_error', 'sso_userinfo_failed', 'sso_identity_mismatch',
    ];

    public $timestamps = true;

    protected $fillable = [
        'user_id',
        'application_id',
        'event',
        'success',
        'ip_address',
        'user_agent',
        'details',
        'metadata',
    ];

    protected function casts(): array
    {
        return [
            'metadata' => 'array',
            'details' => 'array',
            'success' => 'boolean',
            'created_at' => 'datetime',
            'updated_at' => 'datetime',
        ];
    }

    protected $appends = ['action'];

    /**
     * Accessor for 'action' - alias for 'event' for backward compatibility
     */
    public function getActionAttribute(): string
    {
        return $this->event;
    }

    /**
     * The user, also after they were deleted.
     */
    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class)->withTrashed();
    }

    /**
     * The entries of the organization's members, deleted ones included.
     *
     * @param  Builder<AuthenticationLog>  $query
     * @return Builder<AuthenticationLog>
     */
    public function scopeForOrganization(Builder $query, int $organizationId): Builder
    {
        return $query->whereIn('user_id', User::withTrashed()->where('organization_id', $organizationId)->select('id'));
    }

    public function application(): BelongsTo
    {
        return $this->belongsTo(Application::class);
    }

    public function isAlarming(): bool
    {
        return $this->event === 'suspicious_activity' || in_array($this->event, self::FAILED_SIGN_INS, true);
    }

    public function getEventBadgeColor(): string
    {
        if ($this->isAlarming()) {
            return 'danger';
        }

        return match ($this->event) {
            'login_success', 'social_login_success', 'sso_login_success', 'token_refresh', 'mfa_success' => 'success',
            'logout' => 'info',
            'mfa_challenge', 'password_reset' => 'warning',
            default => 'gray',
        };
    }

    public function getEventIcon(): string
    {
        return match ($this->event) {
            'login_success' => 'heroicon-o-arrow-right-on-rectangle',
            'logout' => 'heroicon-o-arrow-left-on-rectangle',
            'login_failed' => 'heroicon-o-x-circle',
            'token_refresh' => 'heroicon-o-arrow-path',
            'mfa_challenge', 'mfa_success', 'failed_mfa' => 'heroicon-o-shield-check',
            'password_reset' => 'heroicon-o-key',
            'suspicious_activity' => 'heroicon-o-exclamation-triangle',
            default => 'heroicon-o-information-circle',
        };
    }
}
