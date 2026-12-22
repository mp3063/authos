<?php

namespace App\OAuth;

use App\Models\User;
use App\Models\UserApplication;
use App\Services\AuthenticationLogService;
use App\Services\SSO\SsoAccessPolicy;
use Illuminate\Contracts\Hashing\Hasher;
use Laravel\Passport\Bridge\UserRepository as PassportUserRepository;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use Override;

class PasswordGrantUserRepository extends PassportUserRepository
{
    public function __construct(
        Hasher $hasher,
        private readonly AuthenticationLogService $authLogService,
        private readonly SsoAccessPolicy $accessPolicy,
    ) {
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

        if ($user === null) {
            return null;
        }

        $clientId = $clientEntity->getIdentifier();
        $application = $this->accessPolicy->accessibleApplication($user, $clientId);

        if ($application === null) {
            $this->authLogService->logAuthenticationEvent($user, 'oauth_access_denied', ['client_id' => $clientId, 'grant_type' => $grantType], success: false);

            return null;
        }

        $this->authLogService->logAuthenticationEvent($user, 'login_success', ['client_id' => $clientId, 'grant_type' => $grantType]);
        UserApplication::recordLogin($user->id, $application->id);

        return $entity;
    }
}
