<?php

namespace Tests\Integration\OAuth;

use App\OAuth\SigningKey;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

class OidcDiscoveryTest extends TestCase
{
    #[Test]
    public function it_serves_discovery_at_the_root_well_known_path(): void
    {
        $issuer = rtrim(config('app.url'), '/');

        $response = $this->getJson('/.well-known/openid-configuration');

        $response->assertOk()
            ->assertJsonPath('issuer', $issuer)
            ->assertJsonPath('authorization_endpoint', $issuer.'/oauth/authorize')
            ->assertJsonPath('token_endpoint', $issuer.'/oauth/token')
            ->assertJsonPath('end_session_endpoint', $issuer.'/oauth/logout')
            ->assertJsonPath('jwks_uri', $issuer.'/api/v1/oauth/jwks');
        $this->assertEmpty($response->headers->getCookies());
        $this->assertSame(array_keys(config('passport.scopes')), $response->json('scopes_supported'));
    }

    #[Test]
    public function it_allows_a_configured_browser_origin_to_fetch_root_discovery(): void
    {
        config(['cors.allowed_origins' => ['https://spa.example']]);

        $response = $this->getJson('/.well-known/openid-configuration', ['Origin' => 'https://spa.example']);

        $response->assertOk()->assertHeader('Access-Control-Allow-Origin', 'https://spa.example');
    }

    #[Test]
    public function it_uses_app_url_as_issuer_regardless_of_host(): void
    {
        $issuer = rtrim(config('app.url'), '/');

        $document = $this->getJson('http://evil.test/.well-known/openid-configuration')->assertOk()->json();

        $this->assertSame($issuer, $document['issuer']);
        foreach (['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri', 'end_session_endpoint'] as $key) {
            $this->assertStringStartsWith($issuer.'/', $document[$key]);
        }
    }

    #[Test]
    public function it_advertises_only_supported_response_types_and_s256(): void
    {
        $document = $this->getJson('/.well-known/openid-configuration')->json();

        $this->assertSame(['code'], $document['response_types_supported']);
        $this->assertSame(['S256'], $document['code_challenge_methods_supported']);
        $this->assertSame(['query'], $document['response_modes_supported']);
        $this->assertContains('none', $document['token_endpoint_auth_methods_supported']);
    }

    #[Test]
    public function it_serves_the_same_document_at_the_api_alias(): void
    {
        $root = $this->getJson('/.well-known/openid-configuration')->json();

        $this->getJson('/api/.well-known/openid-configuration')->assertOk()->assertExactJson($root);
    }

    #[Test]
    public function it_publishes_the_key_from_passport_config_when_set(): void
    {
        $resource = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $details = openssl_pkey_get_details($resource);
        $pem = $details['key'];
        config(['passport.public_key' => str_replace("\n", '\\n', $pem)]);

        $key = $this->getJson('/api/v1/oauth/jwks')->assertOk()->json('keys.0');

        $this->assertSame(rtrim(strtr(base64_encode($details['rsa']['n']), '+/', '-_'), '='), $key['n']);
        $this->assertSame('authos-'.md5($pem), $key['kid']);
        $this->assertSame($pem, SigningKey::publicKeyPem());
    }
}
