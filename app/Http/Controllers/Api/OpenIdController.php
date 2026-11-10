<?php

namespace App\Http\Controllers\Api;

use App\OAuth\SigningKey;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Illuminate\Support\Facades\Auth;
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
    public function userinfo(Request $request): JsonResponse
    {
        $user = Auth::guard('api')->user();

        if (! $user) {
            return response()->json([
                'error' => 'invalid_token',
                'error_description' => 'The access token provided is invalid',
            ], 401);
        }

        // Build userinfo response based on OAuth scopes
        $userInfo = [
            'sub' => (string) $user->id,
        ];

        // Use Laravel Passport's built-in scope checking
        // Add profile information if 'profile' scope is present
        if ($request->user()->tokenCan('profile')) {
            $userInfo['name'] = $user->name;
            $userInfo['preferred_username'] = $user->email;
            $userInfo['picture'] = is_array($user->profile) ? ($user->profile['avatar'] ?? null) : null;
            $userInfo['updated_at'] = $user->updated_at?->timestamp;
        }

        // Add email information if 'email' scope is present
        if ($request->user()->tokenCan('email')) {
            $userInfo['email'] = $user->email;
            $userInfo['email_verified'] = ! is_null($user->email_verified_at);
        }

        // Add organization context
        if ($user->organization) {
            $userInfo['organization_id'] = $user->organization->id;
            $userInfo['organization_name'] = $user->organization->name;
        }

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
