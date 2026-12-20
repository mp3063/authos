<?php

namespace App\Services\Auth;

use App\Models\SocialAccount;
use App\Models\User;

class SocialAccountUnlinker
{
    public function unlink(User $user, string $provider): bool
    {
        $deleted = SocialAccount::query()->where('user_id', $user->id)->where('provider', $provider)->delete() > 0;
        $heldLegacyLink = $user->provider === $provider;

        if ($heldLegacyLink) {
            $user->update([
                'provider' => null,
                'provider_id' => null,
                'provider_token' => null,
                'provider_refresh_token' => null,
                'provider_data' => null,
            ]);
        }

        return $deleted || $heldLegacyLink;
    }
}
