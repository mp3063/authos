<?php

namespace Authos\Socialite;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Laravel\Socialite\Two\AbstractProvider;
use Laravel\Socialite\Two\ProviderInterface;
use Laravel\Socialite\Two\User;

class AuthosProvider extends AbstractProvider implements ProviderInterface
{
    protected $usesPKCE = true;

    protected $scopes = ['openid', 'profile', 'email'];

    protected $scopeSeparator = ' ';

    private string $issuer;

    public function __construct(Request $request, string $issuer, string $clientId, string $clientSecret, string $redirectUrl, array $guzzle = [])
    {
        parent::__construct($request, $clientId, $clientSecret, $redirectUrl, $guzzle);

        $this->issuer = rtrim($issuer, '/');
    }

    public function stateless()
    {
        $this->usesPKCE = false;

        return parent::stateless();
    }

    public function logoutUrl(string $idToken, ?string $postLogoutRedirectUri = null): string
    {
        $query = ['id_token_hint' => $idToken, 'client_id' => $this->clientId];

        if ($postLogoutRedirectUri !== null) {
            $query['post_logout_redirect_uri'] = $postLogoutRedirectUri;
        }

        return $this->endpoint('end_session_endpoint').'?'.http_build_query($query);
    }

    protected function getAuthUrl($state)
    {
        return $this->buildAuthUrlFromBase($this->endpoint('authorization_endpoint'), $state);
    }

    protected function getTokenUrl()
    {
        return $this->endpoint('token_endpoint');
    }

    protected function getUserByToken($token)
    {
        return Http::withToken($token)
            ->acceptJson()
            ->get($this->endpoint('userinfo_endpoint'))
            ->throw()
            ->json();
    }

    protected function mapUserToObject(array $user)
    {
        return (new User)->setRaw($user)->map([
            'id' => $user['sub'],
            'name' => $user['name'] ?? null,
            'email' => $user['email'] ?? null,
            'avatar' => $user['picture'] ?? null,
        ]);
    }

    protected function userInstance(array $response, array $user)
    {
        $mapped = parent::userInstance($response, $user);

        return $mapped->map([...$mapped->attributes, 'id_token' => $response['id_token'] ?? null]);
    }

    private function endpoint(string $name): string
    {
        $key = 'authos.discovery.'.sha1($this->issuer);
        $discovery = Cache::get($key);

        if (! is_array($discovery)) {
            $discovery = $this->fetchDiscovery();
            Cache::put($key, $discovery, 3600);
        }

        if (! is_string($discovery[$name] ?? null)) {
            throw new AuthosDiscoveryException("The AuthOS discovery document at {$this->issuer} has no {$name}.");
        }

        return $discovery[$name];
    }

    /**
     * @return array<string, mixed>
     */
    private function fetchDiscovery(): array
    {
        $discovery = Http::acceptJson()->get($this->issuer.'/.well-known/openid-configuration')->throw()->json();

        if (! is_array($discovery) || rtrim((string) ($discovery['issuer'] ?? ''), '/') !== $this->issuer) {
            throw new AuthosDiscoveryException("The AuthOS discovery document at {$this->issuer} does not name this issuer.");
        }

        foreach (['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint'] as $required) {
            if (! is_string($discovery[$required] ?? null)) {
                throw new AuthosDiscoveryException("The AuthOS discovery document at {$this->issuer} has no {$required}.");
            }
        }

        return $discovery;
    }
}
