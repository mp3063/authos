<?php

namespace App\OAuth;

use Laravel\Passport\Bridge\RefreshToken as PassportRefreshToken;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;

class RefreshToken extends PassportRefreshToken
{
    public function setAccessToken(AccessTokenEntityInterface $accessToken): void
    {
        parent::setAccessToken($accessToken);

        $this->setExpiryDateTime(app(ClientTokenLifetime::class)->clampRefreshToken($accessToken->getClient()->getIdentifier(), $this->getExpiryDateTime()));
    }
}
