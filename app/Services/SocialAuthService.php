<?php

namespace App\Services;

use App\Models\AuthenticationLog;
use App\Models\Invitation;
use App\Models\SocialAccount;
use App\Models\User;
use App\Notifications\SocialAccountLinkedNotification;
use App\Services\Auth\EmailConfirmation;
use App\Services\Auth\LoginGate;
use App\Services\Auth\MemberSignUp;
use App\Services\Auth\MfaChallengeStore;
use App\Services\Auth\MfaSetupTokenIssuer;
use App\Services\Auth\SignUpRefused;
use App\Services\Auth\SocialIdentityResolver;
use App\Services\Auth\SocialLoginState;
use App\Services\Auth\SocialResolution;
use App\Services\Auth\SocialSignUp;
use App\Services\Auth\WebSignIn;
use Exception;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Laravel\Socialite\Contracts\User as SocialiteUser;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\Two\InvalidStateException;

class SocialAuthService
{
    private const PKCE_PROVIDERS = ['twitter'];

    public function __construct(
        private AuthenticationLogService $authLogService,
        private MfaChallengeStore $mfaChallenges,
        private MfaSetupTokenIssuer $mfaSetupTokens,
        private SocialLoginState $states = new SocialLoginState,
        private SocialIdentityResolver $identities = new SocialIdentityResolver,
        private LoginGate $loginGate = new LoginGate,
    ) {}

    /**
     * Get the redirect URL for the given provider with state parameter
     */
    public function getRedirectUrl(string $provider, ?SocialSignUp $signUp = null, ?string $returnTo = null, ?int $linkUserId = null): string
    {
        $driver = $this->driver($provider);
        $driver = $this->addProviderScopes($driver, $provider);
        $codeVerifier = in_array($provider, self::PKCE_PROVIDERS, true) ? Str::random(64) : null;
        $state = $this->states->issue($provider, $signUp, $returnTo, $linkUserId, $codeVerifier);
        $parameters = ['state' => $state];

        if ($codeVerifier !== null) {
            $parameters['code_challenge'] = rtrim(strtr(base64_encode(hash('sha256', $codeVerifier, true)), '+/', '-_'), '=');
            $parameters['code_challenge_method'] = 'S256';
        }

        return $driver
            ->with($parameters)
            ->redirect()
            ->getTargetUrl();
    }

    private function driver(string $provider)
    {
        return Socialite::driver($provider)->stateless()->redirectUrl($this->callbackUrl($provider));
    }

    /**
     * Pages and the API have their own callback; the configured address of either gives both.
     */
    private function callbackUrl(string $provider): string
    {
        $configured = url((string) config("services.{$provider}.redirect"));
        $callback = "/auth/social/{$provider}/callback";

        if (! str_ends_with($configured, $callback)) {
            return $configured;
        }

        $base = Str::chopEnd(Str::chopEnd($configured, $callback), '/api/v1');

        return $base.(request()->hasSession() ? '' : '/api/v1').$callback;
    }

    /**
     * Add provider-specific OAuth scopes
     */
    private function addProviderScopes($driver, string $provider)
    {
        $scopes = match ($provider) {
            'google' => ['openid', 'profile', 'email'],
            'github' => ['user:email'],
            'facebook' => ['email', 'public_profile'],
            'linkedin' => ['openid', 'profile', 'email'],
            default => [],
        };

        if (! empty($scopes)) {
            $driver->scopes($scopes);
        }

        return $driver;
    }

    /**
     * Handle the OAuth callback and authenticate the user
     *
     * @throws SignUpRefused
     */
    public function handleCallback(string $provider): array
    {
        [$user, $linked, $blockedResponse] = $this->resolveUser($provider);

        if ($blockedResponse !== null) {
            return ['blocked' => $blockedResponse];
        }

        if ($user === null) {
            Log::warning('Social sign-in refused for an existing email the provider did not verify', ['provider' => $provider]);

            return ['email_taken' => true];
        }

        if (WebSignIn::isDeactivated($user)) {
            $this->logAuthentication($user, $provider, false);

            return ['inactive' => true];
        }

        if (app(EmailConfirmation::class)->refuses($user)) {
            return ['email_confirmation_required' => true];
        }

        if (! $linked && $user->mustSetUpMfa()) {
            Log::warning('Social sign-in refused for an unlinked account that must set up MFA', [
                'provider' => $provider,
                'user_id' => $user->id,
            ]);

            $this->logAuthentication($user, $provider, false);

            return ['user' => $user, 'mfa_setup_requires_password' => true];
        }

        if ($user->mustSetUpMfa()) {
            $this->authLogService->logAuthenticationEvent($user, 'mfa_setup_required', ['provider' => $provider]);

            return ['user' => $user, 'mfa_setup_required' => true, ...$this->mfaSetupTokens->issue($user)];
        }

        if ($user->requiresMfa()) {
            $this->authLogService->logAuthenticationEvent($user, 'mfa_required', ['provider' => $provider]);

            return [
                'user' => $user,
                'mfa_required' => true,
                'challenge_token' => $this->mfaChallenges->create($user),
                'available_methods' => $user->getMfaMethods(),
            ];
        }

        $tokenResult = $user->createToken('Social Login Token', [
            'openid', 'profile', 'email',
        ]);

        $this->authLogService->logAuthenticationEvent($user, 'token_created', [
            'scopes' => ['openid', 'profile', 'email'],
            'token_id' => $tokenResult->token->id,
        ]);

        $this->logAuthentication($user, $provider, true);

        return [
            'user' => $user,
            'access_token' => $tokenResult->accessToken,
            'refresh_token' => null,
            'expires_in' => 3600,
            'token_type' => 'Bearer',
        ];
    }

    /**
     * @return array{?User, bool, ?JsonResponse}
     */
    public function resolveUser(string $provider): array
    {
        try {
            [$socialUser, $signUp] = $this->receiveProviderUser($provider);

            $resolution = $this->identities->resolve($provider, $socialUser);
            $email = $resolution->user->email ?? (string) $socialUser->getEmail();
            $blockedResponse = $this->loginGate->blockedResponse(request(), $email, null, ['provider' => $provider]);

            if ($blockedResponse !== null) {
                return [null, false, $blockedResponse];
            }

            if ($resolution->user !== null && WebSignIn::isDeactivated($resolution->user)) {
                return [$resolution->user, $resolution->linked, null];
            }

            try {
                return [...DB::transaction(fn (): array => $this->findOrCreateUser($provider, $socialUser, $resolution, $signUp)), null];
            } catch (Exception $e) {
                if ($resolution->user !== null) {
                    $this->logAuthentication($resolution->user, $provider, false);
                }

                throw $e;
            }
        } catch (InvalidStateException|SignUpRefused $e) {
            throw $e;
        } catch (Exception $e) {
            Log::error('Social authentication failed', [
                'provider' => $provider,
                'error' => $e->getMessage(),
                'trace' => $e->getTraceAsString(),
            ]);

            throw new Exception('Social authentication failed: '.$e->getMessage());
        }
    }

    /**
     * @return array{SocialResolution, SocialiteUser}
     */
    public function findPanelUser(string $provider): array
    {
        [$socialUser] = $this->receiveProviderUser($provider);

        return [$this->identities->resolve($provider, $socialUser), $socialUser];
    }

    public function findLinkedUser(string $provider): ?User
    {
        return $this->identities->linkedUser($provider, $this->receiveProviderUser($provider)[0]);
    }

    /**
     * @return array{SocialiteUser, ?User}
     */
    public function receiveLinkIdentity(string $provider): array
    {
        [$socialUser] = $this->receiveProviderUser($provider);

        return [$socialUser, $this->identities->linkedUser($provider, $socialUser)];
    }

    public function connectProvider(User $user, string $provider, SocialiteUser $socialUser): User
    {
        return DB::transaction(fn (): User => $this->isLinkedTo($user, $provider, $socialUser)
            ? $this->updateUserFromSocial($user, $provider, $socialUser)
            : $this->linkSocialAccount($user, $provider, $socialUser));
    }

    /**
     * @return array{SocialiteUser, SocialSignUp}
     */
    private function receiveProviderUser(string $provider): array
    {
        $state = request()->query('state');
        $stateData = is_string($state) && $state !== '' ? $this->states->pull($state) : [];

        if (SocialLoginState::isRequiredFor($provider) && ($stateData['provider'] ?? null) !== $provider) {
            throw new InvalidStateException('Missing OAuth state or state issued for another provider');
        }

        $driver = $this->driver($provider);

        if (is_string($stateData['code_verifier'] ?? null)) {
            $driver->with(['code_verifier' => $stateData['code_verifier']]);
        }

        return [$driver->user(), SocialSignUp::fromState($stateData)];
    }

    /**
     * @return array{?User, bool}
     */
    private function findOrCreateUser(string $provider, SocialiteUser $socialUser, SocialResolution $resolution, SocialSignUp $signUp): array
    {
        if ($resolution->refusesEmailMatch()) {
            return [null, false];
        }

        if ($resolution->user === null) {
            return [$this->createUserFromSocial($provider, $socialUser, $signUp), true];
        }

        if (! $resolution->linked && $resolution->user->requiresMfa()) {
            return [$resolution->user, false];
        }

        return [$this->connectProvider($resolution->user, $provider, $socialUser), true];
    }

    private function isLinkedTo(User $user, string $provider, SocialiteUser $socialUser): bool
    {
        return $this->identities->linkedUser($provider, $socialUser)?->is($user) ?? false;
    }

    /**
     * @throws SignUpRefused
     */
    public function signUp(string $provider, SocialiteUser $socialUser, SocialSignUp $signUp): User
    {
        return DB::transaction(fn (): User => $this->createUserFromSocial($provider, $socialUser, $signUp));
    }

    /**
     * Create a new user from social provider data
     *
     * @throws SignUpRefused
     */
    private function createUserFromSocial(string $provider, SocialiteUser $socialUser, SocialSignUp $signUp): User
    {
        $offer = $signUp->offer();
        app(MemberSignUp::class)->begin($offer);
        $this->ensureUsableEmail($offer?->invitation, $provider, $socialUser);

        $userData = [
            'name' => $socialUser->getName() ?: $socialUser->getNickname() ?: Str::before((string) $socialUser->getEmail(), '@'),
            'email' => $socialUser->getEmail(),
            'avatar' => $socialUser->getAvatar(),
            'organization_id' => $offer?->organization->id,
            'provider' => $provider,
            'provider_id' => $socialUser->getId(),
            'provider_token' => $socialUser->token,
            'provider_refresh_token' => $socialUser->refreshToken,
            'provider_data' => [
                'name' => $socialUser->getName(),
                'email' => $socialUser->getEmail(),
                'avatar' => $socialUser->getAvatar(),
                'nickname' => $socialUser->getNickname(),
                'raw' => $socialUser->getRaw(),
            ],
            'email_verified_at' => now(),
            'is_active' => true,
        ];

        $user = User::create($userData);

        // Create social account record
        SocialAccount::create([
            'user_id' => $user->id,
            'provider' => $provider,
            'provider_id' => $socialUser->getId(),
            'provider_token' => $socialUser->token,
            'provider_refresh_token' => $socialUser->refreshToken,
            'token_expires_at' => $socialUser->expiresIn ? now()->addSeconds($socialUser->expiresIn) : null,
            'email' => $socialUser->getEmail(),
            'name' => $socialUser->getName(),
            'avatar' => $socialUser->getAvatar(),
            'provider_data' => [
                'nickname' => $socialUser->getNickname(),
                'raw' => $socialUser->getRaw(),
            ],
        ]);

        app(MemberSignUp::class)->complete($user, $offer);

        return $user;
    }

    /**
     * @throws SignUpRefused
     */
    private function ensureUsableEmail(?Invitation $invitation, string $provider, SocialiteUser $socialUser): void
    {
        if ($invitation !== null && User::normalizeEmail((string) $socialUser->getEmail()) !== $invitation->email) {
            throw new SignUpRefused(SignUpRefused::INVITATION_EMAIL_MISMATCH, 'The invitation is for a different email address.');
        }

        if (! $this->identities->providerVouchesForEmail($provider, $socialUser)) {
            throw new SignUpRefused($invitation === null ? SignUpRefused::EMAIL_UNCONFIRMED : SignUpRefused::INVITATION_EMAIL_UNCONFIRMED, 'The provider has not confirmed your email address. Sign up with the form instead.');
        }
    }

    /**
     * Update existing user with fresh social data
     */
    private function updateUserFromSocial(User $user, string $provider, SocialiteUser $socialUser): User
    {
        $user->update([
            'name' => $socialUser->getName() ?: $user->name,
            'avatar' => $socialUser->getAvatar(),
            'provider_token' => $socialUser->token,
            'provider_refresh_token' => $socialUser->refreshToken,
            'provider_data' => [
                'name' => $socialUser->getName(),
                'email' => $socialUser->getEmail(),
                'avatar' => $socialUser->getAvatar(),
                'nickname' => $socialUser->getNickname(),
                'raw' => $socialUser->getRaw(),
            ],
        ]);

        // Update or create social account record
        SocialAccount::updateOrCreate(
            [
                'user_id' => $user->id,
                'provider' => $provider,
            ],
            [
                'provider_id' => $socialUser->getId(),
                'provider_token' => $socialUser->token,
                'provider_refresh_token' => $socialUser->refreshToken,
                'token_expires_at' => $socialUser->expiresIn ? now()->addSeconds($socialUser->expiresIn) : null,
                'email' => $socialUser->getEmail(),
                'name' => $socialUser->getName(),
                'avatar' => $socialUser->getAvatar(),
                'provider_data' => [
                    'nickname' => $socialUser->getNickname(),
                    'raw' => $socialUser->getRaw(),
                ],
            ]
        );

        return $user;
    }

    /**
     * Link social account to existing user
     */
    public function linkSocialAccount(User $user, string $provider, SocialiteUser $socialUser): User
    {
        // Check if social account already exists for this provider and provider_id
        $existingSocialAccount = SocialAccount::where('provider', $provider)
            ->where('provider_id', $socialUser->getId())
            ->first();

        if ($existingSocialAccount && $existingSocialAccount->user_id !== $user->id) {
            throw new Exception('This social account is already linked to another user.');
        }

        // Check if user already has this provider linked
        $userExistingAccount = SocialAccount::where('user_id', $user->id)
            ->where('provider', $provider)
            ->first();

        if ($userExistingAccount) {
            throw new Exception('You already have a '.ucfirst($provider).' account linked.');
        }

        // Create new social account record
        SocialAccount::create([
            'user_id' => $user->id,
            'provider' => $provider,
            'provider_id' => $socialUser->getId(),
            'provider_token' => $socialUser->token,
            'provider_refresh_token' => $socialUser->refreshToken,
            'token_expires_at' => $socialUser->expiresIn ? now()->addSeconds($socialUser->expiresIn) : null,
            'email' => $socialUser->getEmail(),
            'name' => $socialUser->getName(),
            'avatar' => $socialUser->getAvatar(),
            'provider_data' => [
                'nickname' => $socialUser->getNickname(),
                'raw' => $socialUser->getRaw(),
            ],
        ]);

        // Update user with social provider information (for backward compatibility)
        $user->update([
            'provider' => $provider,
            'provider_id' => $socialUser->getId(),
            'provider_token' => $socialUser->token,
            'provider_refresh_token' => $socialUser->refreshToken,
            'provider_data' => [
                'name' => $socialUser->getName(),
                'email' => $socialUser->getEmail(),
                'avatar' => $socialUser->getAvatar(),
                'nickname' => $socialUser->getNickname(),
                'raw' => $socialUser->getRaw(),
            ],
            'avatar' => $socialUser->getAvatar() ?: $user->avatar,
        ]);

        $user->notify(new SocialAccountLinkedNotification($provider));

        return $user;
    }

    /**
     * Log authentication event
     */
    public function logAuthentication(User $user, string $provider, bool $success): void
    {
        try {
            AuthenticationLog::create([
                'user_id' => $user->id,
                'event' => $success ? 'social_login_success' : 'social_login_failed',
                'success' => $success,
                'ip_address' => request()->ip() ?? '127.0.0.1',
                'user_agent' => request()->userAgent() ?? 'Unknown',
                'metadata' => [
                    'provider' => $provider,
                    'provider_display_name' => $user->getProviderDisplayName(),
                ],
            ]);
        } catch (Exception $e) {
            Log::error('Failed to log social authentication event', [
                'user_id' => $user->id,
                'provider' => $provider,
                'error' => $e->getMessage(),
            ]);
        }
    }

    /**
     * Get available social providers
     */
    public function getAvailableProviders(): array
    {
        return [
            'google' => [
                'name' => 'Google',
                'enabled' => ! empty(config('services.google.client_id')),
                'icon' => 'fab fa-google',
                'color' => '#db4437',
            ],
            'github' => [
                'name' => 'GitHub',
                'enabled' => ! empty(config('services.github.client_id')),
                'icon' => 'fab fa-github',
                'color' => '#333',
            ],
            'facebook' => [
                'name' => 'Facebook',
                'enabled' => ! empty(config('services.facebook.client_id')),
                'icon' => 'fab fa-facebook-f',
                'color' => '#3b5998',
            ],
            'twitter' => [
                'name' => 'Twitter',
                'enabled' => ! empty(config('services.twitter.client_id')),
                'icon' => 'fab fa-twitter',
                'color' => '#1da1f2',
            ],
            'linkedin' => [
                'name' => 'LinkedIn',
                'enabled' => ! empty(config('services.linkedin.client_id')),
                'icon' => 'fab fa-linkedin-in',
                'color' => '#0077b5',
            ],
        ];
    }

    /**
     * Check if provider is supported
     */
    public function isProviderSupported(string $provider): bool
    {
        $availableProviders = array_keys($this->getAvailableProviders());

        return in_array($provider, $availableProviders);
    }

    /**
     * Check if provider is configured and enabled
     */
    public function isProviderEnabled(string $provider): bool
    {
        $providers = $this->getAvailableProviders();

        return isset($providers[$provider]) && $providers[$provider]['enabled'];
    }
}
