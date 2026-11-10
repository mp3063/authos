<?php

namespace App\OAuth;

use Laravel\Passport\Bridge\AuthCodeRepository;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;

class OidcAuthCodeRepository extends AuthCodeRepository
{
    public function persistNewAuthCode(AuthCodeEntityInterface $authCodeEntity): void
    {
        parent::persistNewAuthCode($authCodeEntity);

        $attributes = request()->attributes;
        $nonce = $attributes->has('oidc.nonce') ? $attributes->get('oidc.nonce') : session()->pull('oidc.nonce');

        $authTime = session('auth_time');
        $columns = array_filter([
            'nonce' => is_string($nonce) ? $nonce : null,
            'auth_time' => is_int($authTime) ? $authTime : null,
        ], fn (mixed $value): bool => $value !== null);

        if ($columns !== []) {
            Passport::authCode()->newQuery()->whereKey($authCodeEntity->getIdentifier())->update($columns);
        }
    }
}
