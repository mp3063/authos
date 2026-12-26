<?php

namespace App\Models;

use App\Services\OAuth\ApplicationClientSync;
use App\Traits\BelongsToOrganization;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\HasOne;

class Application extends Model
{
    use BelongsToOrganization;
    use HasFactory;

    protected $fillable = [
        'organization_id',
        'name',
        'client_id',
        'client_secret',
        'passport_client_id',
        'redirect_uris',
        'post_logout_redirect_uris',
        'allowed_origins',
        'allowed_grant_types',
        'scopes',
        'webhook_url',
        'settings',
        'is_active',
    ];

    protected $hidden = [
        'client_secret',
    ];

    protected function casts(): array
    {
        return [
            'redirect_uris' => 'array',
            'post_logout_redirect_uris' => 'array',
            'allowed_origins' => 'array',
            'allowed_grant_types' => 'array',
            'scopes' => 'array',
            'settings' => 'array',
            'is_active' => 'boolean',
        ];
    }

    public const array CONFIDENTIAL_ONLY_GRANTS = ['password', 'client_credentials'];

    public ?string $plainSecret = null;

    public function save(array $options = []): bool
    {
        if ($this->exists) {
            return parent::save($options);
        }

        return $this->getConnection()->transaction(fn (): bool => parent::save($options));
    }

    public function delete(): ?bool
    {
        return $this->getConnection()->transaction(fn (): ?bool => parent::delete());
    }

    /**
     * Delete the application and keep its log entries without it.
     */
    public function deleteKeepingTraces(): bool
    {
        return $this->getConnection()->transaction(function (): bool {
            $this->authenticationLogs()->update(['application_id' => null]);

            return (bool) $this->delete();
        });
    }

    public function isPublicClient(): bool
    {
        return ($this->settings['client_type'] ?? 'confidential') === 'public';
    }

    public function autoApproves(): bool
    {
        return $this->booleanSetting('auto_approve') ?? false;
    }

    public function requiresPkce(): bool
    {
        return $this->isPublicClient() || ($this->booleanSetting('require_pkce') ?? true);
    }

    private function booleanSetting(string $key): ?bool
    {
        $value = $this->settings[$key] ?? null;

        return $value === null ? null : filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    }

    public function organization(): BelongsTo
    {
        return $this->belongsTo(Organization::class);
    }

    public function users(): BelongsToMany
    {
        return $this->belongsToMany(User::class, 'user_applications')
            ->withPivot(['granted_by', 'granted_at', 'metadata', 'permissions', 'last_login_at', 'login_count'])
            ->withTimestamps();
    }

    public function ssoConfiguration(): HasOne
    {
        return $this->hasOne(SSOConfiguration::class);
    }

    public function ssoSessions(): HasMany
    {
        return $this->hasMany(SSOSession::class);
    }

    public function groups(): BelongsToMany
    {
        return $this->belongsToMany(ApplicationGroup::class, 'application_group_applications');
    }

    public function authenticationLogs(): HasMany
    {
        return $this->hasMany(AuthenticationLog::class);
    }

    public function regenerateSecret(): string
    {
        return app(ApplicationClientSync::class)->rotateSecret($this);
    }

    public function hasSSOEnabled(): bool
    {
        return $this->ssoConfiguration && $this->ssoConfiguration->isActive();
    }
}
