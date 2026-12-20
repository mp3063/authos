<?php

namespace App\OAuth;

use DateTimeImmutable;
use Laravel\Passport\Bridge\AccessToken as PassportAccessToken;

class AccessToken extends PassportAccessToken
{
    public function setExpiryDateTime(DateTimeImmutable $dateTime): void
    {
        parent::setExpiryDateTime(app(ClientTokenLifetime::class)->clampAccessToken($this->getClient()->getIdentifier(), $dateTime));
    }
}
