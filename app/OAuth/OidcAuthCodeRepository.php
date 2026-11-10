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

        if (is_string($nonce)) {
            Passport::authCode()->newQuery()->whereKey($authCodeEntity->getIdentifier())->update(['nonce' => $nonce]);
        }
    }
}
