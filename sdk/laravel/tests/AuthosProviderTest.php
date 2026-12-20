<?php

namespace Authos\Socialite\Tests;

use Authos\Socialite\AuthosDiscoveryException;
use Authos\Socialite\AuthosProvider;
use Authos\Socialite\AuthosServiceProvider;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use Illuminate\Http\Request;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\Http;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\SocialiteServiceProvider;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\Test;

class AuthosProviderTest extends TestCase
{
    private const ISSUER = 'https://auth.example.com';

    protected function getPackageProviders($app): array
    {
        return [SocialiteServiceProvider::class, AuthosServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('cache.default', 'array');
        $app['config']->set('services.authos', [
            'issuer' => self::ISSUER.'/',
            'client_id' => 'client-123',
            'client_secret' => 'secret-456',
            'redirect' => 'https://rp.example.com/callback',
        ]);
    }

    private function fakeDiscovery(): void
    {
        Http::fake([
            self::ISSUER.'/.well-known/openid-configuration' => Http::response([
                'issuer' => self::ISSUER,
                'authorization_endpoint' => self::ISSUER.'/oauth/authorize',
                'token_endpoint' => self::ISSUER.'/oauth/token',
                'userinfo_endpoint' => self::ISSUER.'/api/v1/oauth/userinfo',
                'end_session_endpoint' => self::ISSUER.'/oauth/logout',
            ]),
            self::ISSUER.'/api/v1/oauth/userinfo' => Http::response([
                'sub' => '42',
                'name' => 'Ada Lovelace',
                'email' => 'ada@example.com',
                'picture' => 'https://cdn.example.com/ada.png',
            ]),
        ]);
    }

    private function provider(array $query = [], ?Store $session = null): AuthosProvider
    {
        $request = Request::create('/callback', 'GET', $query);
        $request->setLaravelSession($session ?? new Store('test', new ArraySessionHandler(10)));
        $this->app->instance('request', $request);

        return Socialite::driver('authos');
    }

    #[Test]
    public function it_redirects_to_the_discovered_authorize_endpoint_with_pkce(): void
    {
        $this->fakeDiscovery();

        $session = new Store('test', new ArraySessionHandler(10));
        $url = $this->provider(session: $session)->redirect()->getTargetUrl();

        $this->assertStringStartsWith(self::ISSUER.'/oauth/authorize?', $url);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $this->assertSame('client-123', $query['client_id']);
        $this->assertSame('https://rp.example.com/callback', $query['redirect_uri']);
        $this->assertSame('code', $query['response_type']);
        $this->assertSame('openid profile email', $query['scope']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $verifier = $session->get('code_verifier');
        $this->assertSame(
            rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
            $query['code_challenge'],
        );
        $this->assertNotEmpty($query['state']);
    }

    #[Test]
    public function it_maps_userinfo_to_a_socialite_user(): void
    {
        $this->fakeDiscovery();
        $session = new Store('test', new ArraySessionHandler(10));
        $session->put('state', 'abc');
        $session->put('code_verifier', 'verifier-xyz');
        $history = [];
        $mock = new MockHandler([new Response(200, ['Content-Type' => 'application/json'], json_encode([
            'access_token' => 'at-1',
            'refresh_token' => 'rt-1',
            'expires_in' => 3600,
            'id_token' => 'id-token-jwt',
        ]))]);
        $stack = HandlerStack::create($mock);
        $stack->push(Middleware::history($history));

        $user = $this->provider(['code' => 'auth-code', 'state' => 'abc'], $session)
            ->setHttpClient(new Client(['handler' => $stack]))
            ->user();

        $this->assertSame('42', $user->getId());
        $this->assertSame('Ada Lovelace', $user->getName());
        $this->assertSame('ada@example.com', $user->getEmail());
        $this->assertSame('https://cdn.example.com/ada.png', $user->getAvatar());
        $this->assertSame('at-1', $user->token);
        $this->assertSame('rt-1', $user->refreshToken);
        $this->assertSame('id-token-jwt', $user->id_token);
        $this->assertSame('42', $user->id);
        $this->assertSame('42', $user['sub']);
        $this->assertSame('ada@example.com', $user['email']);
        $this->assertSame('Ada Lovelace', $user['name']);
        $this->assertSame('ada@example.com', $user->attributes['email']);

        $this->assertSame(self::ISSUER.'/oauth/token', (string) $history[0]['request']->getUri());
        parse_str((string) $history[0]['request']->getBody(), $form);
        $this->assertSame('verifier-xyz', $form['code_verifier']);
        $this->assertSame('auth-code', $form['code']);
        $this->assertSame('secret-456', $form['client_secret']);
        Http::assertSent(fn ($request) => $request->url() === self::ISSUER.'/api/v1/oauth/userinfo'
            && $request->hasHeader('Authorization', 'Bearer at-1'));
    }

    #[Test]
    public function it_builds_a_logout_url(): void
    {
        $this->fakeDiscovery();

        $url = $this->provider()->logoutUrl('id-token-jwt', 'https://rp.example.com/signed-out');

        $this->assertSame(
            self::ISSUER.'/oauth/logout?'.http_build_query([
                'id_token_hint' => 'id-token-jwt',
                'client_id' => 'client-123',
                'post_logout_redirect_uri' => 'https://rp.example.com/signed-out',
            ]),
            $url,
        );
        $this->assertStringNotContainsString('post_logout', $this->provider()->logoutUrl('id-token-jwt'));
    }

    #[Test]
    public function it_fetches_discovery_once_per_issuer(): void
    {
        $this->fakeDiscovery();

        $this->provider()->logoutUrl('a');
        $this->provider()->logoutUrl('b');

        Http::assertSentCount(1);
    }

    #[Test]
    public function stateless_works_without_a_session(): void
    {
        $this->fakeDiscovery();
        $this->app->instance('request', Request::create('/login', 'GET'));

        $url = Socialite::driver('authos')->stateless()->redirect()->getTargetUrl();

        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $this->assertSame('client-123', $query['client_id']);
        $this->assertArrayNotHasKey('code_challenge', $query);
    }

    #[Test]
    public function missing_end_session_endpoint_throws_a_clear_exception(): void
    {
        Http::fake([self::ISSUER.'/.well-known/openid-configuration' => Http::response([
            'issuer' => self::ISSUER,
            'authorization_endpoint' => self::ISSUER.'/oauth/authorize',
            'token_endpoint' => self::ISSUER.'/oauth/token',
            'userinfo_endpoint' => self::ISSUER.'/api/v1/oauth/userinfo',
        ])]);

        $this->expectException(AuthosDiscoveryException::class);
        $this->expectExceptionMessage('end_session_endpoint');

        $this->provider()->logoutUrl('id-token');
    }

    #[Test]
    public function malformed_discovery_is_not_cached(): void
    {
        Http::fake([self::ISSUER.'/.well-known/openid-configuration' => Http::sequence()
            ->push(['error' => 'maintenance'])
            ->push([
                'issuer' => self::ISSUER,
                'authorization_endpoint' => self::ISSUER.'/oauth/authorize',
                'token_endpoint' => self::ISSUER.'/oauth/token',
                'userinfo_endpoint' => self::ISSUER.'/api/v1/oauth/userinfo',
                'end_session_endpoint' => self::ISSUER.'/oauth/logout',
            ])]);

        try {
            $this->provider()->logoutUrl('id-token');
            $this->fail('A malformed discovery document was accepted.');
        } catch (AuthosDiscoveryException) {
        }

        $this->assertStringStartsWith(self::ISSUER.'/oauth/logout?', $this->provider()->logoutUrl('id-token'));
    }
}
