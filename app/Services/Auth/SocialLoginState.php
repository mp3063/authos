<?php

namespace App\Services\Auth;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Laravel\Socialite\Two\InvalidStateException;

class SocialLoginState
{
    private const SESSION_KEY = 'social_login.state';

    public function issue(string $provider, ?SocialSignUp $signUp, ?string $returnTo, ?int $linkUserId = null, ?string $codeVerifier = null): string
    {
        $state = bin2hex(random_bytes(32));
        $returnTo = AuthorizeReturnTo::sanitize($returnTo);

        cache()->put("oauth_state:{$state}", [
            'provider' => $provider,
            'organization_slug' => $signUp?->organizationSlug,
            'invitation_token' => $signUp?->invitationToken,
            'terms_accepted' => $signUp !== null && $signUp->termsAccepted,
            'return_to' => $returnTo,
            'link_user_id' => $linkUserId,
            'code_verifier' => $codeVerifier,
            'ip_address' => request()->ip(),
            'user_agent' => request()->userAgent(),
        ], now()->addMinutes(5));

        if (request()->hasSession()) {
            request()->session()->put(self::SESSION_KEY, hash('sha256', $state));
        }

        return $state;
    }

    public static function isRequiredFor(string $provider): bool
    {
        return true;
    }

    public function returnTo(string $state, string $provider): ?string
    {
        $stateData = cache()->get("oauth_state:{$state}");

        if (! is_array($stateData) || ($stateData['provider'] ?? null) !== $provider) {
            return null;
        }

        return AuthorizeReturnTo::sanitize($stateData['return_to'] ?? null);
    }

    public function linkUserId(string $state, string $provider): ?int
    {
        $stateData = cache()->get("oauth_state:{$state}");

        if (! is_array($stateData) || ($stateData['provider'] ?? null) !== $provider) {
            return null;
        }

        return is_int($stateData['link_user_id'] ?? null) ? $stateData['link_user_id'] : null;
    }

    public function signUp(string $state, string $provider): ?SocialSignUp
    {
        $stateData = cache()->get("oauth_state:{$state}");

        if (! is_array($stateData) || ($stateData['provider'] ?? null) !== $provider || ! ($stateData['terms_accepted'] ?? false)) {
            return null;
        }

        return SocialSignUp::fromState($stateData);
    }

    public function belongsToSession(Request $request, string $state): bool
    {
        $expected = $request->session()->pull(self::SESSION_KEY);

        return is_string($expected) && hash_equals($expected, hash('sha256', $state));
    }

    /**
     * @return array<string, mixed>
     */
    public function pull(string $state): array
    {
        $stateData = cache()->pull("oauth_state:{$state}");

        if (! $stateData) {
            throw new InvalidStateException('Invalid or expired OAuth state parameter');
        }

        if ($stateData['ip_address'] !== request()->ip()) {
            Log::warning('OAuth state IP mismatch', [
                'stored_ip' => $stateData['ip_address'],
                'request_ip' => request()->ip(),
            ]);
        }

        return $stateData;
    }
}
