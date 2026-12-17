<?php

namespace App\OAuth;

use App\Models\User;
use Illuminate\Database\Eloquent\Builder;
use Laravel\Passport\Bridge\RefreshTokenRepository as PassportRefreshTokenRepository;
use Laravel\Passport\Passport;

class RefreshTokenRepository extends PassportRefreshTokenRepository
{
    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        return Passport::refreshToken()->newQuery()
            ->whereKey($tokenId)
            ->where('revoked', false)
            ->whereHas('accessToken', fn (Builder $accessToken): Builder => $accessToken->where(
                fn (Builder $owner): Builder => $owner->whereNull('user_id')
                    ->orWhereIn('user_id', User::query()->where('is_active', true)->select('id'))
            ))
            ->doesntExist();
    }
}
