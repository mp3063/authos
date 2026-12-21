<?php

namespace App\Models;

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
        static::deleted(fn (UserApplication $access) => $access->revokeTokens());
    }

    private function revokeTokens(): void
    {
        $clientId = Application::whereKey($this->application_id)->value('passport_client_id');

        if ($clientId === null) {
            return;
        }

        Passport::token()->newQuery()->where('user_id', $this->user_id)->where('client_id', $clientId)->delete();
        Passport::authCode()->newQuery()->where('user_id', $this->user_id)->where('client_id', $clientId)->delete();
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
