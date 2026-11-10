<?php

namespace App\Services;

use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\Role;
use App\Models\SocialAccount;
use App\Models\User;
use App\Services\Auth\AuthorizeReturnTo;
use App\Services\Auth\MfaChallengeStore;
use App\Services\Auth\MfaSetupTokenIssuer;
use Exception;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Laravel\Socialite\Contracts\User as SocialiteUser;
use Laravel\Socialite\Facades\Socialite;

class SocialAuthService
{
    public function __construct(
        private AuthenticationLogService $authLogService,
        private MfaChallengeStore $mfaChallenges,
        private MfaSetupTokenIssuer $mfaSetupTokens,
    ) {}

    /**
     * Get the redirect URL for the given provider with state parameter
     */
    public function getRedirectUrl(string $provider, ?string $organizationSlug = null, ?string $returnTo = null): string
    {
        // Twitter (OAuth 1.0) doesn't support stateless() or custom state parameter
        if ($provider === 'twitter') {
            $driver = Socialite::driver($provider);
            $driver = $this->addProviderScopes($driver, $provider);

            return $driver->redirect()->getTargetUrl();
        }

        $driver = Socialite::driver($provider)->stateless();

        // Add additional scopes based on provider
        $driver = $this->addProviderScopes($driver, $provider);

        // Store state with organization for validation during callback
        $state = $this->generateState($provider, $organizationSlug, $returnTo);

        return $driver
            ->with(['state' => $state])
            ->redirect()
            ->getTargetUrl();
    }

    /**
     * Generate and store OAuth state parameter for CSRF protection
     */
    private function generateState(string $provider, ?string $organizationSlug = null, ?string $returnTo = null): string
    {
        $state = bin2hex(random_bytes(32));

        // Store state in cache with expiration (5 minutes)
        cache()->put("oauth_state:{$state}", [
            'provider' => $provider,
            'organization_slug' => $organizationSlug,
            'return_to' => AuthorizeReturnTo::sanitize($returnTo),
            'ip_address' => request()->ip(),
            'user_agent' => request()->userAgent(),
        ], now()->addMinutes(5));

        return $state;
    }

    public function stateReturnTo(string $state, string $provider): ?string
    {
        $stateData = cache()->get("oauth_state:{$state}");

        if (! is_array($stateData) || ($stateData['provider'] ?? null) !== $provider) {
            return null;
        }

        return AuthorizeReturnTo::sanitize($stateData['return_to'] ?? null);
    }

    /**
     * Validate OAuth state parameter
     */
    private function validateState(string $state): array
    {
        $stateData = cache()->pull("oauth_state:{$state}");

        if (! $stateData) {
            throw new Exception('Invalid or expired OAuth state parameter');
        }

        // Additional security: verify IP and user agent
        if ($stateData['ip_address'] !== request()->ip()) {
            Log::warning('OAuth state IP mismatch', [
                'stored_ip' => $stateData['ip_address'],
                'request_ip' => request()->ip(),
            ]);
        }

        return $stateData;
    }

    /**
     * Add provider-specific OAuth scopes
     */
    private function addProviderScopes($driver, string $provider)
    {
        // Twitter uses OAuth 1.0 which doesn't support scopes
        if ($provider === 'twitter') {
            return $driver;
        }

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
        [$user, $linked] = $this->resolveUser($provider, $organizationSlug);

        if (! $linked && $user->mustSetUpMfa()) {
            Log::warning('Social sign-in refused for an unlinked account that must set up MFA', [
                'provider' => $provider,
                'user_id' => $user->id,
            ]);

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
     * @return array{User, bool}
     */
    public function resolveUser(string $provider, ?string $organizationSlug = null): array
    {
        try {
            [$socialUser, $stateOrganizationSlug] = $this->receiveProviderUser($provider);

            return DB::transaction(fn (): array => $this->findOrCreateUser($provider, $socialUser, $organizationSlug ?? $stateOrganizationSlug));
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
     * @return array{?User, SocialiteUser}
     */
    public function findPanelUser(string $provider): array
    {
        [$socialUser] = $this->receiveProviderUser($provider);

        return [$this->findExistingUser($provider, $socialUser), $socialUser];
    }

    public function connectProvider(User $user, string $provider, SocialiteUser $socialUser): User
    {
        return DB::transaction(fn (): User => $this->isLinkedTo($user, $provider, $socialUser)
            ? $this->updateUserFromSocial($user, $socialUser)
            : $this->linkSocialAccount($user, $provider, $socialUser));
    }

    /**
     * @return array{SocialiteUser, ?string}
     */
    private function receiveProviderUser(string $provider): array
    {
        $state = request()->query('state');
        $stateData = $state ? $this->validateState($state) : [];

        return [Socialite::driver($provider)->stateless()->user(), $stateData['organization_slug'] ?? null];
    }

    /**
     * @return array{User, bool}
     */
    private function findOrCreateUser(string $provider, SocialiteUser $socialUser, ?string $organizationSlug): array
    {
        $user = $this->findExistingUser($provider, $socialUser);

        if ($user === null) {
            return [$this->createUserFromSocial($provider, $socialUser, $organizationSlug), true];
        }

        if (! $this->isLinkedTo($user, $provider, $socialUser) && $user->requiresMfa()) {
            return [$user, false];
        }

        return [$this->connectProvider($user, $provider, $socialUser), true];
    }

    private function findExistingUser(string $provider, SocialiteUser $socialUser): ?User
    {
        return User::findBySocialProvider($provider, $socialUser->getId())
            ?? User::where('email', $socialUser->getEmail())->first();
    }

    public function isLinkedTo(User $user, string $provider, SocialiteUser $socialUser): bool
    {
        return $user->provider === $provider && (string) $user->provider_id === (string) $socialUser->getId();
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

        // Assign default role
        $this->assignDefaultRole($user, $organization);

        return $user;
    }

    /**
     * Update existing user with fresh social data
     */
    private function updateUserFromSocial(User $user, SocialiteUser $socialUser): User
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
                'provider' => $user->provider,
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
                'ip_address' => request()->ip(),
                'user_agent' => request()->userAgent(),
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
