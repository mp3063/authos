<?php

namespace App\OAuth;

use App\Models\User;
use App\Models\UserApplication;
use App\Services\AuthenticationLogService;
use Illuminate\Contracts\Hashing\Hasher;
use Laravel\Passport\Bridge\UserRepository as PassportUserRepository;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use Override;

class PasswordGrantUserRepository extends PassportUserRepository
{
    public function __construct(Hasher $hasher, private readonly AuthenticationLogService $authLogService)
    {
        parent::__construct($hasher);
    }

    #[Override]
    public function getUserEntityByUserCredentials(
        string $username,
        string $password,
        string $grantType,
        ClientEntityInterface $clientEntity,
    ): ?UserEntityInterface {
        $entity = parent::getUserEntityByUserCredentials($username, $password, $grantType, $clientEntity);
        $user = $entity === null ? null : User::find($entity->getIdentifier());

        if ($user !== null) {
            $this->authLogService->logAuthenticationEvent($user, 'login_success', ['client_id' => $clientEntity->getIdentifier(), 'grant_type' => $grantType]);
            UserApplication::recordClientLogin($user->id, $clientEntity->getIdentifier());
        }

        return $entity;
    }
}
