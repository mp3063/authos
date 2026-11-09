<?php

namespace App\OAuth;

use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository as PassportClientRepository;

class ClientRepository extends PassportClientRepository
{
    public function find(string|int $id): ?Client
    {
        if (! Str::isUuid((string) $id)) {
            return null;
        }

        return parent::find($id);
    }
}
