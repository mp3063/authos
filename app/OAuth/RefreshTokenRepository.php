<?php

namespace App\OAuth;

use App\Models\User;
use Laravel\Passport\Bridge\RefreshTokenRepository as PassportRefreshTokenRepository;
use Laravel\Passport\Passport;

class RefreshTokenRepository extends PassportRefreshTokenRepository
{
    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        if (parent::isRefreshTokenRevoked($tokenId)) {
            return true;
        }

        $userId = Passport::token()->newQuery()
            ->whereKey(Passport::refreshToken()->newQuery()->whereKey($tokenId)->value('access_token_id'))
            ->value('user_id');

        if ($userId === null) {
            return false;
        }

        return User::query()->whereKey($userId)->where('is_active', false)->exists();
    }
}
