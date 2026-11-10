<?php

namespace App\OAuth;

use App\Http\Controllers\Api\OpenIdController;
use App\Models\User;

class IdTokenClaims
{
    /**
     * @param  list<string>  $scopes
     * @return array<string, mixed>
     */
    public function for(User $user, string $clientId, array $scopes, ?string $nonce, ?int $authTime): array
    {
        $issuedAt = now()->timestamp;

        $claims = [
            'iss' => OpenIdController::issuer(),
            'sub' => (string) $user->id,
            'aud' => $clientId,
            'iat' => $issuedAt,
            'exp' => $issuedAt + (int) config('oauth.tokens.id_token_lifetime'),
        ];

        if ($authTime !== null) {
            $claims['auth_time'] = $authTime;
        }

        if ($nonce !== null) {
            $claims['nonce'] = $nonce;
        }

        if (in_array('profile', $scopes, true)) {
            $claims['name'] = $user->name;
            $claims['preferred_username'] = $user->email;

            if ($user->updated_at !== null) {
                $claims['updated_at'] = $user->updated_at->timestamp;
            }

            if (is_array($user->profile) && ! empty($user->profile['avatar'])) {
                $claims['picture'] = $user->profile['avatar'];
            }
        }

        if (in_array('email', $scopes, true)) {
            $claims['email'] = $user->email;
            $claims['email_verified'] = $user->email_verified_at !== null;
        }

        $organization = $user->organization;

        if ($organization !== null) {
            $claims['organization_id'] = $organization->id;
            $claims['organization_name'] = $organization->name;
        }

        return $claims;
    }
}
