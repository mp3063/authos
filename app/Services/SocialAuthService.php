<?php

namespace App\Services;

use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\Role;
use App\Models\SocialAccount;
use App\Models\User;
use App\Notifications\SocialAccountLinkedNotification;
use App\Services\Auth\LoginGate;
use App\Services\Auth\MfaChallengeStore;
use App\Services\Auth\MfaSetupTokenIssuer;
use App\Services\Auth\SocialIdentityResolver;
use App\Services\Auth\SocialLoginState;
use App\Services\Auth\SocialResolution;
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
    public function getRedirectUrl(string $provider, ?string $organizationSlug = null, ?string $returnTo = null, ?int $linkUserId = null): string
    {
        $driver = Socialite::driver($provider)->stateless();
        $driver = $this->addProviderScopes($driver, $provider);
        $codeVerifier = in_array($provider, self::PKCE_PROVIDERS, true) ? Str::random(64) : null;
        $state = $this->states->issue($provider, $organizationSlug, $returnTo, $linkUserId, $codeVerifier);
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
     */
    public function handleCallback(string $provider, ?string $organizationSlug = null): array
    {
        [$user, $linked, $blockedResponse] = $this->resolveUser($provider, $organizationSlug);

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
    public function resolveUser(string $provider, ?string $organizationSlug = null): array
    {
        try {
            [$socialUser, $stateOrganizationSlug] = $this->receiveProviderUser($provider);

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
                return [...DB::transaction(fn (): array => $this->findOrCreateUser($provider, $socialUser, $resolution, $organizationSlug ?? $stateOrganizationSlug)), null];
            } catch (Exception $e) {
                if ($resolution->user !== null) {
                    $this->logAuthentication($resolution->user, $provider, false);
                }

                throw $e;
            }
        } catch (InvalidStateException $e) {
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
     * @return array{SocialiteUser, ?string}
     */
    private function receiveProviderUser(string $provider): array
    {
        $state = request()->query('state');
        $stateData = is_string($state) && $state !== '' ? $this->states->pull($state) : [];

        if (SocialLoginState::isRequiredFor($provider) && ($stateData['provider'] ?? null) !== $provider) {
            throw new InvalidStateException('Missing OAuth state or state issued for another provider');
        }

        $driver = Socialite::driver($provider)->stateless();

        if (is_string($stateData['code_verifier'] ?? null)) {
            $driver->with(['code_verifier' => $stateData['code_verifier']]);
        }

        return [$driver->user(), $stateData['organization_slug'] ?? null];
    }

    /**
     * @return array{?User, bool}
     */
    private function findOrCreateUser(string $provider, SocialiteUser $socialUser, SocialResolution $resolution, ?string $organizationSlug): array
    {
        if ($resolution->refusesEmailMatch()) {
            return [null, false];
        }

        if ($resolution->user === null) {
            return [$this->createUserFromSocial($provider, $socialUser, $organizationSlug), true];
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
     * Create a new user from social provider data
     */
    private function createUserFromSocial(string $provider, SocialiteUser $socialUser, ?string $organizationSlug = null): User
    {
        // Determine organization
        $organization = null;
        if ($organizationSlug) {
            $organization = Organization::where('slug', $organizationSlug)->first();
            if (! $organization) {
                throw new Exception('Organization not found');
            }

            if (! $organization->allowsRegistration()) {
                throw new Exception('Organization does not allow registration');
            }
        }

        $userData = [
            'name' => $socialUser->getName(),
            'email' => $socialUser->getEmail(),
            'avatar' => $socialUser->getAvatar(),
            'organization_id' => $organization?->id,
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
            'email_verified_at' => $this->identities->providerVouchesForEmail($provider, $socialUser) ? now() : null,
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

        // Assign default role
        $this->assignDefaultRole($user, $organization);

        return $user;
    }

    /**
     * Update existing user with fresh social data
     */
    private function updateUserFromSocial(User $user, string $provider, SocialiteUser $socialUser): User
    {
        $user->update([
            'name' => $socialUser->getName(),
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
     * Assign default role to new social user
     */
    private function assignDefaultRole(User $user, ?Organization $organization): void
    {
        try {
            $defaultRoles = Role::query()
                ->where('guard_name', 'api')
                ->whereRaw('LOWER(name) = ?', ['user']);

            $role = (clone $defaultRoles)->where('organization_id', $organization?->id)->first()
                ?? (clone $defaultRoles)->whereNull('organization_id')->first();

            if ($role) {
                app(UserRoleService::class)->assignRole($user, (string) $role->id);
            }
        } catch (Exception $e) {
            Log::warning('Failed to assign default role to social user', [
                'user_id' => $user->id,
                'organization_id' => $organization?->id,
                'error' => $e->getMessage(),
            ]);
        }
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
