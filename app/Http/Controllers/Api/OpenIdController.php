<?php

namespace App\Http\Controllers\Api;

use App\OAuth\IdTokenClaims;
use App\OAuth\SigningKey;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Illuminate\Support\Facades\Auth;
use Laravel\Passport\AccessToken;
use RuntimeException;

class OpenIdController extends BaseController
{
    public static function issuer(): string
    {
        return rtrim(config('app.url'), '/');
    }

    /**
     * OpenID Connect Discovery endpoint
     * GET /.well-known/openid-configuration
     */
    public function discovery(): JsonResponse
    {
        $issuer = self::issuer();

        return response()->json([
            'issuer' => $issuer,
            'authorization_endpoint' => $issuer.'/oauth/authorize',
            'token_endpoint' => $issuer.'/oauth/token',
            'userinfo_endpoint' => $issuer.'/api/v1/oauth/userinfo',
            'jwks_uri' => $issuer.'/api/v1/oauth/jwks',
            'end_session_endpoint' => $issuer.'/oauth/logout',
            'scopes_supported' => array_keys(config('passport.scopes')),
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query'],
            'grant_types_supported' => [
                'authorization_code',
                'refresh_token',
                'client_credentials',
            ],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => [
                'client_secret_basic',
                'client_secret_post',
                'none',
            ],
            'claims_supported' => [
                'sub',
                'name',
                'preferred_username',
                'email',
                'email_verified',
                'picture',
                'updated_at',
                'organization_id',
                'organization_name',
                'iss',
                'aud',
                'exp',
                'iat',
                'auth_time',
                'nonce',
            ],
        ]);
    }

    /**
     * UserInfo endpoint for OpenID Connect
     * GET /oauth/userinfo
     */
    public function userinfo(Request $request, IdTokenClaims $claimsBuilder): JsonResponse
    {
        $user = Auth::guard('api')->user();

        if (! $user) {
            return response()->json([
                'error' => 'invalid_token',
                'error_description' => 'The access token provided is invalid',
            ], 401);
        }

        $scopes = array_values(array_filter(
            ['profile', 'email'],
            fn (string $scope): bool => $user->tokenCan($scope),
        ));

        $token = $user->token();
        $clientId = $token instanceof AccessToken ? (string) $token->oauth_client_id : '';

        $userInfo = array_diff_key(
            $claimsBuilder->for($user, $clientId, $scopes, null, null),
            array_flip(['iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce']),
        );

        return response()->json($userInfo);
    }

    /**
     * JSON Web Key Set (JWKS) endpoint
     * GET /oauth/jwks
     */
    public function jwks(): JsonResponse
    {
        try {
            $publicKey = SigningKey::publicKeyPem();
        } catch (RuntimeException) {
            return response()->json([
                'error' => 'server_error',
                'error_description' => 'Public key not found',
            ], 500);
        }

        // Parse the public key to extract parameters
        $publicKeyResource = openssl_pkey_get_public($publicKey);

        if ($publicKeyResource === false) {
            return response()->json([
                'error' => 'server_error',
                'error_description' => 'Invalid public key format',
            ], 500);
        }

        $keyDetails = openssl_pkey_get_details($publicKeyResource);

        if (! $keyDetails || $keyDetails['type'] !== OPENSSL_KEYTYPE_RSA) {
            return response()->json([
                'error' => 'server_error',
                'error_description' => 'Invalid key format',
            ], 500);
        }

        // Convert RSA key parameters to JWK format
        $modulus = $this->base64UrlEncode($keyDetails['rsa']['n']);
        $exponent = $this->base64UrlEncode($keyDetails['rsa']['e']);

        return response()->json([
            'keys' => [
                [
                    'kty' => 'RSA',
                    'use' => 'sig',
                    'kid' => SigningKey::kid(),
                    'n' => $modulus,
                    'e' => $exponent,
                    'alg' => 'RS256',
                ],
            ],
        ]);
    }

    /**
     * Base64 URL encode helper
     */
    private function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
