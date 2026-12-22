<?php

namespace App\OAuth;

use App\Models\User;
use App\Models\UserApplication;
use App\Services\SSO\SsoAccessPolicy;
use Laravel\Passport\Bridge\AuthCodeRepository;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;

class OidcAuthCodeRepository extends AuthCodeRepository
{
    public function __construct(private readonly SsoAccessPolicy $accessPolicy) {}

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
        $user = User::find($authCodeEntity->getUserIdentifier());
        $application = $user === null ? null : $this->accessPolicy->accessibleApplication($user, $authCodeEntity->getClient()->getIdentifier());

        if ($application === null) {
            throw OAuthServerException::accessDenied(redirectUri: $authCodeEntity->getRedirectUri());
        }

        parent::persistNewAuthCode($authCodeEntity);

        if (! $this->isSilentRenewal()) {
            UserApplication::recordLogin($user->id, $application->id);
        }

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

    private function isSilentRenewal(): bool
    {
        $prompt = request()->query('prompt');

        return is_string($prompt) && in_array('none', explode(' ', $prompt), true);
    }
}
