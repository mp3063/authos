<?php

namespace App\Models;

use App\Models\Concerns\HasComplianceRecords;
use App\Models\Concerns\HasEnterpriseIntegrations;
use App\Models\Concerns\ManagesOrganizationRoles;
use Closure;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Cache;

class Organization extends Model
{
    use HasComplianceRecords;
    use HasEnterpriseIntegrations;
    use HasFactory;
    use ManagesOrganizationRoles;
    use SoftDeletes;

    public const int MIN_SESSION_TIMEOUT = 300;

    public const int MAX_SESSION_TIMEOUT = 86400;

    public const array DEFAULT_SETTINGS = [
        'require_mfa' => false,
        'allow_registration' => false,
        'session_timeout' => 3600,
        'password_policy' => [
            'min_length' => 8,
            'require_uppercase' => true,
            'require_lowercase' => true,
            'require_numbers' => true,
            'require_symbols' => false,
        ],
    ];

    protected $fillable = [
        'name',
        'slug',
        'description',
        'website',
        'settings',
        'is_active',
        'logo',
    ];

    protected function casts(): array
    {
        return [
            'settings' => 'array',
            'is_active' => 'boolean',
        ];
    }

    /**
     * @param  Closure(array<string, mixed>): array<string, mixed>  $change
     * @param  array<string, mixed>  $attributes
     */
    public function changeSettings(Closure $change, array $attributes = []): void
    {
        // Not a transaction: the observer drops caches and sends events, which must not run before a commit.
        Cache::lock("organization-settings:{$this->getKey()}", 10)->block(10, function () use ($change, $attributes): void {
            $this->refresh();
            $this->update([...$attributes, 'settings' => $change((array) $this->settings)]);
        });
    }

    public function requiresMfa(): bool
    {
        return filter_var($this->settings['require_mfa'] ?? false, FILTER_VALIDATE_BOOLEAN);
    }

    public function sessionTimeout(): ?int
    {
        $seconds = filter_var(data_get($this->getAttribute('settings'), 'session_timeout'), FILTER_VALIDATE_INT);

        return is_int($seconds) && $seconds > 0 ? max(self::MIN_SESSION_TIMEOUT, $seconds) : null;
    }

    public function allowsRegistration(): bool
    {
        if ($this->is_active === false) {
            return false;
        }

        return filter_var($this->settings['allow_registration'] ?? false, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) ?? false;
    }

    public function applications(): HasMany
    {
        return $this->hasMany(Application::class);
    }

    public function organizationUsers(): HasMany
    {
        return $this->hasMany(User::class);
    }

    public function invitations(): HasMany
    {
        return $this->hasMany(Invitation::class);
    }

    public function applicationGroups(): HasMany
    {
        return $this->hasMany(ApplicationGroup::class);
    }

    /**
     * Get all users who have access to any application in this organization
     */
    public function users(): Builder
    {
        return User::whereHas('applications', function ($query) {
            $query->where('organization_id', $this->id);
        })->distinct();
    }

    /**
     * Get users with their application access details for this organization
     */
    public function usersWithApplications(): Collection
    {
        return $this->applications()
            ->with(['users' => function ($query) {
                $query->withPivot(['granted_at', 'last_login_at', 'login_count']);
            }])
            ->get()
            ->pluck('users')
            ->flatten()
            ->unique('id');
    }

    /**
     * Check if user has any role in this organization
     */
    public function hasUser(User $user): bool
    {
        return $user->organization_id === $this->id ||
               $user->roles()->where('organization_id', $this->id)->exists();
    }

    /**
     * Get statistics for this organization
     */
    public function getStatistics(): array
    {
        return [
            'users_count' => $this->organizationUsers()->count(),
            'applications_count' => $this->applications()->count(),
            'roles_count' => $this->roles()->count(),
            'permissions_count' => $this->permissions()->count(),
        ];
    }
}
