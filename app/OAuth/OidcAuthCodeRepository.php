<?php

namespace App\OAuth;

use App\Models\Application;
use App\Models\User;
use App\Models\UserApplication;
use Laravel\Passport\Bridge\AuthCodeRepository;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;

class OidcAuthCodeRepository extends AuthCodeRepository
{
    public function isAuthCodeRevoked(string $codeId): bool
    {
        return Passport::authCode()->newQuery()
            ->whereKey($codeId)
            ->where('revoked', false)
            ->whereIn('user_id', User::query()->notDeactivated()->select('users.id'))
            ->doesntExist();
    }

    public function persistNewAuthCode(AuthCodeEntityInterface $authCodeEntity): void
    {
        parent::persistNewAuthCode($authCodeEntity);
        $this->recordApplicationLogin($authCodeEntity);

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

    private function recordApplicationLogin(AuthCodeEntityInterface $authCodeEntity): void
    {
        $applicationId = Application::query()->where('passport_client_id', $authCodeEntity->getClient()->getIdentifier())->value('id');

        if ($applicationId !== null) {
            UserApplication::recordLogin((int) $authCodeEntity->getUserIdentifier(), $applicationId);
        }
    }
}
