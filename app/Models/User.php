<?php

namespace App\Models;

use App\Models\Concerns\HasEmailAddress;
use App\Models\Concerns\HasLastLogin;
use App\Models\Concerns\HasSocialLogin;
use App\Models\Concerns\InteractsWithOrganizationRoles;
use App\Models\Concerns\ResolvesOrganizationPermissions;
use App\Services\Auth\EmailConfirmation;
use App\Traits\BelongsToOrganization;
use Filament\Auth\MultiFactor\App\Contracts\HasAppAuthentication;
use Filament\Auth\MultiFactor\App\Contracts\HasAppAuthenticationRecovery;
use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Laravel\Passport\HasApiTokens;
use Override;
use SensitiveParameter;
use Spatie\Permission\Traits\HasRoles;

class User extends Authenticatable implements FilamentUser, HasAppAuthentication, HasAppAuthenticationRecovery
{
    use BelongsToOrganization;
    use HasApiTokens;
    use HasEmailAddress;
    use HasFactory;
    use HasLastLogin;
    use HasRoles;
    use HasSocialLogin;
    use InteractsWithOrganizationRoles;
    use Notifiable;
    use ResolvesOrganizationPermissions;
    use SoftDeletes;

    /**
     * Transient properties that should not be saved to database
     */
    public $permissionsTeamId;

    public ?string $deletionReason = null;

    protected $fillable = [
        'name',
        'email',
        'password',
        'avatar',
        'profile',
        'metadata',
        'organization_id',
        'email_verified_at',
        'password_changed_at',
        'two_factor_secret',
        'two_factor_recovery_codes',
        'two_factor_confirmed_at',
        'mfa_methods',
        'is_active',
        'provider',
        'provider_id',
        'provider_token',
        'provider_refresh_token',
        'provider_data',
        // Virtual attributes for backward compatibility
        'mfa_secret',
        'mfa_backup_codes',
    ];

    protected $hidden = [
        'password',
        'remember_token',
        'two_factor_secret',
        'two_factor_recovery_codes',
        'provider_token',
        'provider_refresh_token',
        'session_version',
        'mfa_setup_required',
        'must_confirm_email',
        'bulk_import_job_id',
        'bulk_import_row',
    ];

    /**
     * Attributes that should never be mass assigned or saved to database
     */
    // Note: Using $fillable instead of $guarded for explicit mass assignment protection
    // The permissionsTeamId is a transient property (public $permissionsTeamId) and won't be saved to DB

    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'last_login_at' => 'datetime',
            'is_active' => 'boolean',
            'password' => 'hashed',
            'password_changed_at' => 'datetime',
            'profile' => 'array',
            'metadata' => 'array',
            'two_factor_confirmed_at' => 'datetime',
            'mfa_methods' => 'array',
            'mfa_setup_required' => 'boolean',
            'must_confirm_email' => 'boolean',
            'session_version' => 'integer',
            'provider_data' => 'array',
            'two_factor_recovery_codes' => 'array',
            'mfa_backup_codes' => 'array',
        ];
    }

    protected $appends = [
        'mfa_enabled',
    ];

    /**
     * Roles and permissions exist for the web guard only; the API uses the same ones.
     */
    public function getDefaultGuardName(): string
    {
        return 'web';
    }

    public function findForPassport(string $username): ?self
    {
        return self::query()->forEmail($username)->first();
    }

    public function organization(): BelongsTo
    {
        return $this->belongsTo(Organization::class);
    }

    public function applications(): BelongsToMany
    {
        return $this->belongsToMany(Application::class, 'user_applications')
            ->withPivot(['permissions', 'metadata', 'last_login_at', 'login_count', 'granted_at', 'granted_by'])
            ->withTimestamps()
            ->using(UserApplication::class);
    }

    public function ssoSessions(): HasMany
    {
        return $this->hasMany(SSOSession::class);
    }

    public function authenticationLogs(): HasMany
    {
        return $this->hasMany(AuthenticationLog::class);
    }

    public function hasMfaEnabled(): bool
    {
        return ! empty($this->mfa_methods);
    }

    public function requiresMfa(): bool
    {
        return $this->hasMfaEnabled() || $this->mustSetUpMfa();
    }

    public function mustSetUpMfa(): bool
    {
        return ! $this->hasMfaEnabled() && ($this->mfa_setup_required || ($this->organization?->requiresMfa() ?? false));
    }

    public function getMfaMethods(): array
    {
        return $this->mfa_methods ?? [];
    }

    public function getAppAuthenticationSecret(): ?string
    {
        return $this->two_factor_secret ? decrypt($this->two_factor_secret) : null;
    }

    public function saveAppAuthenticationSecret(#[SensitiveParameter] ?string $secret): void
    {
        $this->forceFill([
            'two_factor_secret' => $secret === null ? null : encrypt($secret),
            'mfa_methods' => $secret === null ? null : ['totp'],
            'two_factor_confirmed_at' => $secret === null ? null : now(),
        ])->save();
    }

    public function getAppAuthenticationHolderName(): string
    {
        return $this->email;
    }

    /**
     * @return ?array<string>
     */
    public function getAppAuthenticationRecoveryCodes(): ?array
    {
        return $this->two_factor_recovery_codes;
    }

    /**
     * @param  ?array<string>  $codes
     */
    public function saveAppAuthenticationRecoveryCodes(#[SensitiveParameter] ?array $codes): void
    {
        $this->forceFill(['two_factor_recovery_codes' => $codes])->save();
    }

    /**
     * Get MFA enabled status as virtual attribute
     */
    protected function mfaEnabled(): Attribute
    {
        return Attribute::get(fn (): bool => $this->hasMfaEnabled());
    }

    /**
     * MFA Secret Accessor - Provides backward compatibility for tests
     */
    public function getMfaSecretAttribute(): ?string
    {
        return $this->two_factor_secret;
    }

    /**
     * MFA Secret Mutator - Provides backward compatibility for tests
     */
    public function setMfaSecretAttribute(?string $value): void
    {
        $this->attributes['two_factor_secret'] = $value;
    }

    /**
     * MFA Backup Codes Accessor - Provides backward compatibility for tests
     */
    public function getMfaBackupCodesAttribute(): array
    {
        if (empty($this->two_factor_recovery_codes)) {
            return [];
        }

        // Handle both string and array formats
        if (is_string($this->two_factor_recovery_codes)) {
            return json_decode($this->two_factor_recovery_codes, true) ?? [];
        }

        return $this->two_factor_recovery_codes ?? [];
    }

    /**
     * MFA Backup Codes Mutator - Provides backward compatibility for tests
     */
    public function setMfaBackupCodesAttribute(array $value): void
    {
        $this->attributes['two_factor_recovery_codes'] = json_encode($value);
    }

    /**
     * Validate user for Laravel Passport password grant
     * This method is called by Passport to perform additional validation
     * during password grant authentication
     */
    public function validateForPassportPasswordGrant(string $password): bool
    {
        if ($this->isDeactivated()) {
            return false;
        }

        if (! Hash::check($password, $this->password)) {
            return false;
        }

        return ! app(EmailConfirmation::class)->refuses($this) && ! $this->requiresMfa();
    }

    /**
     * Check if user can access the Filament admin panel
     */
    #[Override]
    public function canAccessPanel(Panel $panel): bool
    {
        return ! $this->isDeactivated() && ($this->isSuperAdmin() || $this->hasOrganizationPermission('admin.access'));
    }

    public function delete(): ?bool
    {
        return $this->getConnection()->transaction(fn (): ?bool => parent::delete());
    }

    /**
     * Delete the account for good; its log entries, incidents and lockouts and the roles it made or granted stay without it.
     */
    public function forceDeleteKeepingTraces(): bool
    {
        return DB::transaction(function (): bool {
            self::withTrashed()->whereKey($this->id)->lockForUpdate()->first();

            foreach ([AuthenticationLog::class, SecurityIncident::class, AccountLockout::class] as $trace) {
                $trace::query()->where('user_id', $this->id)->update(['user_id' => null]);
            }

            CustomRole::withTrashed()->where('created_by', $this->id)->update(['created_by' => null]);
            DB::table('user_custom_roles')->where('granted_by', $this->id)->update(['granted_by' => null]);

            $this->notifications()->delete();

            return (bool) $this->forceDelete();
        });
    }

    public function currentSessionVersion(): int
    {
        return (int) self::withTrashed()->whereKey($this->getKey())->value('session_version');
    }

    public function isDeactivated(): bool
    {
        if ($this->trashed() || (isset($this->is_active) && ! $this->is_active)) {
            return true;
        }

        if ($this->organization_id === null || $this->organization?->is_active === true) {
            return false;
        }

        return ! $this->isSuperAdmin();
    }

    /**
     * @param  Builder<User>  $query
     * @return Builder<User>
     */
    public function scopeNotDeactivated(Builder $query): Builder
    {
        return $query->where('users.is_active', true)->where(fn (Builder $owner): Builder => $owner
            ->whereNull('users.organization_id')
            ->orWhereIn('users.organization_id', Organization::query()->where('is_active', true)->select('id'))
            ->orWhereIn('users.id', $this->superAdminIds()));
    }
}
