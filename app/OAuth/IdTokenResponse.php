<?php

namespace App\OAuth;

use App\Models\User;
use DateTimeImmutable;
use Illuminate\Support\Arr;
use Laravel\Passport\Passport;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Builder;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use Throwable;

class IdTokenResponse extends BearerTokenResponse
{
    private const array REGISTERED_CLAIMS = ['iss', 'sub', 'aud', 'iat', 'exp'];

    public function __construct(private IdTokenClaims $claims) {}

    /**
     * @return array<string, string>
     */
    protected function getExtraParams(AccessTokenEntityInterface $accessToken): array
    {
        $scopes = array_map(fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(), $accessToken->getScopes());
        $userId = $accessToken->getUserIdentifier();

        if ($userId === null || ! in_array('openid', $scopes, true) || ! in_array(request('grant_type'), ['authorization_code', 'refresh_token'], true)) {
            return [];
        }

        $user = User::find($userId);

        if ($user === null) {
            return [];
        }

        $authCode = $this->authCode();

        $claims = $this->claims->for(
            $user,
            $accessToken->getClient()->getIdentifier(),
            $scopes,
            $authCode['nonce'],
            $authCode['auth_time'],
        );

        return ['id_token' => $this->sign($claims)];
    }

    /**
     * @return array{nonce: ?string, auth_time: ?int}
     */
    private function authCode(): array
    {
        $none = ['nonce' => null, 'auth_time' => null];
        $code = request('code');

        if (request('grant_type') !== 'authorization_code' || ! is_string($code)) {
            return $none;
        }

        try {
            $payload = json_decode($this->decrypt($code));
        } catch (Throwable) {
            return $none;
        }

        if (! is_object($payload) || ! is_string($payload->auth_code_id ?? null)) {
            return $none;
        }

        $row = Passport::authCode()->newQuery()->whereKey($payload->auth_code_id)->first(['nonce', 'auth_time']);

        return [
            'nonce' => is_string($row?->nonce) ? $row->nonce : null,
            'auth_time' => is_numeric($row?->auth_time) ? (int) $row->auth_time : null,
        ];
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function sign(array $claims): string
    {
        $builder = Builder::new(new JoseEncoder, ChainedFormatter::withUnixTimestampDates())
            ->withHeader('kid', SigningKey::kid())
            ->issuedBy($claims['iss'])
            ->relatedTo($claims['sub'])
            ->permittedFor($claims['aud'])
            ->issuedAt(new DateTimeImmutable('@'.$claims['iat']))
            ->expiresAt(new DateTimeImmutable('@'.$claims['exp']));

        foreach (Arr::except($claims, self::REGISTERED_CLAIMS) as $name => $value) {
            $builder = $builder->withClaim($name, $value);
        }

        return $builder->getToken(new Sha256, InMemory::plainText(SigningKey::privateKeyPem()))->toString();
    }
}
