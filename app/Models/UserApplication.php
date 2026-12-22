<?php

namespace App\Models;

use App\Services\CacheInvalidationService;
use Illuminate\Database\Eloquent\Relations\Pivot;
use Laravel\Passport\Passport;

class UserApplication extends Pivot
{
    protected $table = 'user_applications';

    protected $fillable = [
        'user_id',
        'application_id',
        'permissions',
        'metadata',
        'last_login_at',
        'login_count',
        'granted_at',
        'granted_by',
    ];

    protected static function booted(): void
    {
        static::deleted(fn (UserApplication $access) => self::revokeTokens($access->user_id, [$access->application_id]));
        static::saved(self::invalidateCaches(...));
        static::deleted(self::invalidateCaches(...));
    }

    private static function invalidateCaches(UserApplication $access): void
    {
        app(CacheInvalidationService::class)->invalidateOrganizationCaches(User::withTrashed()->whereKey($access->user_id)->value('organization_id'));
    }

    public static function recordLogin(int $userId, int $applicationId): void
    {
        self::query()
            ->where('user_id', $userId)
            ->where('application_id', $applicationId)
            ->increment('login_count', 1, ['last_login_at' => now()]);
    }

    /**
     * @param  array<int, int|string>  $applicationIds
     */
    public static function revokeTokens(int $userId, array $applicationIds): void
    {
        $clientIds = Application::whereKey($applicationIds)->whereNotNull('passport_client_id')->pluck('passport_client_id');

        Passport::token()->newQuery()->where('user_id', $userId)->whereIn('client_id', $clientIds)->delete();
        Passport::authCode()->newQuery()->where('user_id', $userId)->whereIn('client_id', $clientIds)->delete();
    }

    protected function casts(): array
    {
        return [
            'permissions' => 'array',
            'metadata' => 'array',
            'last_login_at' => 'datetime',
            'granted_at' => 'datetime',
        ];
    }
}
