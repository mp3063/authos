<?php

namespace App\Http\Controllers\Api;

use App\Filament\Pages\Auth\Register;
use App\Models\Role;
use App\Models\User;
use App\Services\Auth\AuthorizeReturnTo;
use App\Services\Auth\EmailConfirmation;
use App\Services\Auth\LoginGate;
use App\Services\Auth\SignUpRefused;
use App\Services\Auth\SocialAccountUnlinker;
use App\Services\Auth\SocialIdentityResolver;
use App\Services\Auth\SocialLoginState;
use App\Services\Auth\SocialSignUp;
use App\Services\Auth\WebSignIn;
use App\Services\SocialAuthService;
use App\Services\UserRoleService;
use Filament\Facades\Filament;
use Filament\Notifications\Notification;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Laravel\Socialite\Contracts\User as SocialiteUser;
use Laravel\Socialite\Two\InvalidStateException;

class SocialAuthController extends BaseController
{
    private const string PROVIDER_UNAVAILABLE = 'This sign-in provider is not available.';

    private const HOSTED_FAILURE = 'We could not sign you in with that provider. Please try again.';

    public function __construct(
        private SocialAuthService $socialAuthService,
        private WebSignIn $webSignIn,
        private SocialLoginState $socialLoginState,
        private LoginGate $loginGate,
        private EmailConfirmation $emailConfirmation,
    ) {}

    /**
     * Get available social providers
     */
    public function providers(): JsonResponse
    {
        try {
            $providers = $this->socialAuthService->getAvailableProviders();

            // Filter only enabled providers
            $enabledProviders = array_filter($providers, fn (array $provider): bool => $provider['enabled']);

            return response()->json([
                'success' => true,
                'data' => [
                    'providers' => $enabledProviders,
                    'count' => count($enabledProviders),
                ],
            ]);
        } catch (\Exception $e) {
            Log::error('Failed to get social providers', [
                'error' => $e->getMessage(),
                'trace' => $e->getTraceAsString(),
            ]);

            report($e);

            return response()->json([
                'success' => false,
                'message' => 'Failed to get social providers',
            ], 500);
        }
    }

    /**
     * Redirect to social provider
     */
    public function redirect(Request $request, string $provider): JsonResponse
    {
        try {
            // Validate provider
            if (! $this->socialAuthService->isProviderSupported($provider)) {
                return response()->json([
                    'success' => false,
                    'message' => 'Unsupported social provider',
                ], 400);
            }

            if (! $this->socialAuthService->isProviderEnabled($provider)) {
                return response()->json([
                    'success' => false,
                    'message' => 'Social provider is not configured',
                ], 400);
            }

            [$organizationSlug, $invitationToken] = array_map(fn (mixed $value): ?string => is_string($value) ? $value : null, [$request->query('organization'), $request->query('invitation_token')]);

            // Get redirect URL with state parameter
            $redirectUrl = $this->socialAuthService->getRedirectUrl($provider, new SocialSignUp($organizationSlug, $invitationToken, $request->boolean('terms_accepted')));

            return response()->json([
                'success' => true,
                'data' => [
                    'redirect_url' => $redirectUrl,
                    'provider' => $provider,
                    'organization' => $organizationSlug,
                ],
            ]);
        } catch (\Exception $e) {
            Log::error('Social auth redirect failed', [
                'provider' => $provider,
                'error' => $e->getMessage(),
                'trace' => $e->getTraceAsString(),
            ]);

            report($e);

            return response()->json([
                'success' => false,
                'message' => 'Failed to generate redirect URL',
            ], 500);
        }
    }

    /**
     * Handle OAuth callback
     */
    public function callback(Request $request, string $provider): JsonResponse
    {
        try {
            // Validate provider
            if (! $this->socialAuthService->isProviderSupported($provider)) {
                return response()->json([
                    'success' => false,
                    'message' => 'Unsupported social provider',
                ], 400);
            }

            if (! $this->socialAuthService->isProviderEnabled($provider)) {
                return response()->json([
                    'success' => false,
                    'message' => 'Social provider is not configured',
                ], 400);
            }

            // Handle the callback
            $result = $this->socialAuthService->handleCallback($provider);

            if (isset($result['blocked'])) {
                return $result['blocked'];
            }

            if ($result['email_taken'] ?? false) {
                return response()->json([
                    'error' => 'email_taken',
                    'message' => SocialIdentityResolver::EMAIL_TAKEN_MESSAGE,
                ], 409);
            }

            if ($result['inactive'] ?? false) {
                return WebSignIn::inactiveResponse();
            }

            if ($result['email_confirmation_required'] ?? false) {
                return EmailConfirmation::response();
            }

            if ($result['mfa_setup_requires_password'] ?? false) {
                return response()->json([
                    'success' => false,
                    'message' => 'Sign in with your email and password to set up multi-factor authentication before using social sign-in.',
                    'error' => 'mfa_setup_requires_password',
                ], 403);
            }

            if ($result['mfa_setup_required'] ?? false) {
                return response()->json([
                    'message' => 'Your organization requires multi-factor authentication. Set it up to continue.',
                    'error' => 'mfa_setup_required',
                    'setup_token' => $result['setup_token'],
                    'token_type' => $result['token_type'],
                    'expires_in' => $result['expires_in'],
                ], 403);
            }

            if ($result['mfa_required'] ?? false) {
                return response()->json([
                    'message' => 'Multi-factor authentication is required',
                    'mfa_required' => true,
                    'challenge_token' => $result['challenge_token'],
                    'available_methods' => $result['available_methods'],
                ], 202);
            }

            $responseData = [
                'access_token' => $result['access_token'],
                'refresh_token' => $result['refresh_token'],
                'expires_in' => $result['expires_in'],
                'token_type' => $result['token_type'],
                'user' => [
                    'id' => $result['user']->id,
                    'name' => $result['user']->name,
                    'email' => $result['user']->email,
                    'avatar' => $result['user']->avatar,
                    'provider' => $result['user']->provider,
                    'provider_display_name' => $result['user']->getProviderDisplayName(),
                    'organization' => $result['user']->organization ? [
                        'id' => $result['user']->organization->id,
                        'name' => $result['user']->organization->name,
                        'slug' => $result['user']->organization->slug,
                    ] : null,
                    'roles' => Role::whereKey(app(UserRoleService::class)->assignedRoleIds($result['user']))
                        ->where(fn ($query) => $query->whereNull('organization_id')->orWhere('organization_id', $result['user']->organization_id))
                        ->pluck('name')->unique()->values(),
                    'permissions' => $result['user']->organizationPermissionNames(),
                    'is_social_user' => $result['user']->isSocialUser(),
                    'has_password' => $result['user']->hasPassword(),
                    'mfa_enabled' => $result['user']->hasMfaEnabled(),
                    'is_active' => $result['user']->is_active,
                    'created_at' => $result['user']->created_at,
                    'updated_at' => $result['user']->updated_at,
                ],
            ];

            return response()->json([
                'success' => true,
                'message' => 'Authentication successful',
                'data' => $responseData,
            ]);
        } catch (SignUpRefused $refusal) {
            return response()->json([
                'success' => false,
                'error' => $refusal->error,
                'message' => $refusal->getMessage(),
            ], 422);
        } catch (InvalidStateException) {
            Log::warning('Social auth callback refused an invalid state', ['provider' => $provider]);

            return response()->json([
                'success' => false,
                'error' => 'invalid_state',
                'message' => 'The sign-in request is invalid or has expired. Please start again.',
            ], 400);
        } catch (\Exception $e) {
            Log::error('Social auth callback failed', [
                'provider' => $provider,
                'error' => $e->getMessage(),
                'trace' => $e->getTraceAsString(),
            ]);

            return response()->json([
                'success' => false,
                'message' => 'Authentication failed',
            ], 400);
        }
    }

    /**
     * Handle social login from web (for admin panel)
     */
    public function webLogin(Request $request, string $provider): RedirectResponse
    {
        $returnTo = AuthorizeReturnTo::sanitize($request->query('return_to'));

        if ($returnTo !== null && ! config('services.hosted_social_login')) {
            return $this->refuseHostedLogin(self::HOSTED_FAILURE);
        }

        try {
            // Validate provider
            if (! $this->socialAuthService->isProviderSupported($provider)) {
                return $this->failWebLogin($returnTo, self::PROVIDER_UNAVAILABLE);
            }

            if (! $this->socialAuthService->isProviderEnabled($provider)) {
                return $this->failWebLogin($returnTo, self::PROVIDER_UNAVAILABLE);
            }

            // Get redirect URL and redirect user
            $redirectUrl = $this->socialAuthService->getRedirectUrl($provider, null, $returnTo);

            return redirect($redirectUrl);
        } catch (\Exception $e) {
            Log::error('Social web login redirect failed', [
                'provider' => $provider,
                'error' => $e->getMessage(),
            ]);

            return $this->failWebLogin($returnTo, self::HOSTED_FAILURE);
        }
    }

    /**
     * Handle OAuth callback for web login
     */
    public function webCallback(Request $request, string $provider): RedirectResponse
    {
        $state = $request->query('state');
        $returnTo = is_string($state) ? $this->socialLoginState->returnTo($state, $provider) : null;
        $linkUserId = is_string($state) ? $this->socialLoginState->linkUserId($state, $provider) : null;

        if ($linkUserId !== null) {
            return $this->linkCallback($request, $provider, $state, $linkUserId);
        }

        if ($returnTo !== null) {
            return $this->hostedCallback($request, $provider, $state, $returnTo);
        }

        if (SocialLoginState::isRequiredFor($provider) && (! is_string($state) || ! $this->socialLoginState->belongsToSession($request, $state))) {
            return $this->refusePanelLogin(self::HOSTED_FAILURE);
        }

        $signUp = is_string($state) ? $this->socialLoginState->signUp($state, $provider) : null;

        try {
            // Validate provider
            if (! $this->socialAuthService->isProviderSupported($provider)) {
                return $this->refusePanelLogin(self::PROVIDER_UNAVAILABLE);
            }

            if (! $this->socialAuthService->isProviderEnabled($provider)) {
                return $this->refusePanelLogin(self::PROVIDER_UNAVAILABLE);
            }

            [$resolution, $socialUser] = $this->socialAuthService->findPanelUser($provider);

            $email = $resolution->user->email ?? (string) $socialUser->getEmail();
            $blockedResponse = $this->loginGate->blockedResponse($request, $email, null, ['provider' => $provider]);

            if ($blockedResponse !== null) {
                return $this->refusePanelLogin(LoginGate::blockedMessage($blockedResponse));
            }

            if ($resolution->refusesEmailMatch()) {
                return $this->refusePanelLogin(SocialIdentityResolver::EMAIL_TAKEN_TITLE, SocialIdentityResolver::EMAIL_TAKEN_HINT);
            }

            $user = $resolution->user;

            if ($user === null && $signUp !== null) {
                return $this->signUpInPanel($request, $provider, $socialUser, $signUp);
            }

            if ($user !== null && ($user->requiresMfa() || ! $user->canAccessPanel(Filament::getPanel('admin')))) {
                $this->socialAuthService->logAuthentication($user, $provider, false);
            }

            if ($user !== null && ! WebSignIn::isDeactivated($user) && $this->emailConfirmation->refuses($user)) {
                return $this->refusePanelLogin(EmailConfirmation::MESSAGE);
            }

            if ($user?->requiresMfa()) {
                return $this->refusePanelLogin(
                    'Sign in with your email, password and authenticator code.',
                    'Social sign-in is not available for accounts that use multi-factor authentication.',
                );
            }

            if ($user !== null && WebSignIn::isDeactivated($user)) {
                return $this->refusePanelLogin(WebSignIn::DEACTIVATED_MESSAGE);
            }

            // Check if user has admin access
            if (! $user?->canAccessPanel(Filament::getPanel('admin'))) {
                return $this->refusePanelLogin('You have no access to this panel.', 'Ask an administrator of your organization for access.');
            }

            try {
                $this->socialAuthService->connectProvider($user, $provider, $socialUser);
            } catch (\Exception $e) {
                $this->socialAuthService->logAuthentication($user, $provider, false);

                throw $e;
            }

            // Log the user in
            auth()->login($user);
            $request->session()->regenerate();
            $this->socialAuthService->logAuthentication($user, $provider, true);

            return redirect('/admin');
        } catch (\Exception $e) {
            Log::error('Social web callback failed', [
                'provider' => $provider,
                'error' => $e->getMessage(),
            ]);

            return $this->refusePanelLogin(self::HOSTED_FAILURE);
        }
    }

    private function signUpInPanel(Request $request, string $provider, SocialiteUser $socialUser, SocialSignUp $signUp): RedirectResponse
    {
        try {
            $user = $this->socialAuthService->signUp($provider, $socialUser, $signUp);
        } catch (SignUpRefused $refusal) {
            $this->refusePanelLogin($refusal->getMessage());

            return redirect()->route('filament.admin.auth.register', array_filter(['organization' => $signUp->organizationSlug, 'invitation' => $signUp->invitationToken]));
        }

        if (! $user->canAccessPanel(Filament::getPanel('admin'))) {
            Register::notifyMemberWithoutPanelAccess();

            return redirect('/admin/login');
        }

        auth()->login($user);
        $request->session()->regenerate();
        $this->socialAuthService->logAuthentication($user, $provider, true);

        return redirect('/admin');
    }

    private function hostedCallback(Request $request, string $provider, string $state, string $returnTo): RedirectResponse
    {
        if (! config('services.hosted_social_login') || ! $this->socialLoginState->belongsToSession($request, $state)) {
            return $this->refuseHostedLogin(self::HOSTED_FAILURE);
        }

        try {
            if (! $this->socialAuthService->isProviderEnabled($provider)) {
                return $this->refuseHostedLogin(self::HOSTED_FAILURE);
            }

            $user = $this->socialAuthService->findLinkedUser($provider);

            return $user === null
                ? $this->refuseHostedLogin($this->notLinkedMessage($provider))
                : $this->admitHostedUser($request, $user, $provider, $returnTo);
        } catch (\Exception $e) {
            Log::error('Hosted social callback failed', [
                'provider' => $provider,
                'error' => $e->getMessage(),
            ]);

            return $this->refuseHostedLogin(self::HOSTED_FAILURE);
        }
    }

    private function linkCallback(Request $request, string $provider, string $state, int $linkUserId): RedirectResponse
    {
        $user = Auth::guard('web')->user();
        $name = $this->providerName($provider);

        if (! $user instanceof User || $user->id !== $linkUserId || ! $this->socialLoginState->belongsToSession($request, $state)) {
            return $this->connectionsRedirect(error: 'The connection request expired. Try again.');
        }

        try {
            [$socialUser, $owner] = $this->socialAuthService->receiveLinkIdentity($provider);

            if ($owner !== null && $owner->id !== $user->id) {
                return $this->connectionsRedirect(error: "This {$name} account is already connected to another user.");
            }

            $this->socialAuthService->connectProvider($user, $provider, $socialUser);
        } catch (\Exception $e) {
            Log::error('Social account link callback failed', ['provider' => $provider, 'error' => $e->getMessage()]);

            return $this->connectionsRedirect(error: "Could not connect {$name}. Try again.");
        }

        return $this->connectionsRedirect(status: "{$name} is now connected.");
    }

    private function connectionsRedirect(?string $status = null, ?string $error = null): RedirectResponse
    {
        $redirect = redirect()->route('account.connections');

        return $error !== null ? $redirect->withErrors(['provider' => $error]) : $redirect->with('status', $status);
    }

    private function providerName(string $provider): string
    {
        return $this->socialAuthService->getAvailableProviders()[$provider]['name'] ?? ucfirst($provider);
    }

    private function admitHostedUser(Request $request, User $user, string $provider, string $returnTo): RedirectResponse
    {
        $blockedResponse = $this->loginGate->blockedResponse($request, $user->email, null, ['provider' => $provider]);

        if ($blockedResponse !== null) {
            return $this->refuseHostedLogin(LoginGate::blockedMessage($blockedResponse));
        }

        if (WebSignIn::isDeactivated($user)) {
            $this->socialAuthService->logAuthentication($user, $provider, false);

            return $this->refuseHostedLogin(WebSignIn::DEACTIVATED_MESSAGE);
        }

        if ($this->emailConfirmation->refuses($user)) {
            return $this->refuseHostedLogin(EmailConfirmation::MESSAGE);
        }

        $request->session()->put('url.intended', $returnTo);

        if ($user->mustSetUpMfa()) {
            $this->webSignIn->beginMfaSetup($request, $user, false);

            return redirect()->route('mfa.setup');
        }

        if ($user->requiresMfa()) {
            $this->webSignIn->beginMfaChallenge($request, $user, false);

            return redirect()->route('login.mfa');
        }

        $refusal = $this->webSignIn->signIn($request, $user, false, ['provider' => $provider]);

        if ($refusal !== null) {
            return $this->refuseHostedLogin($refusal);
        }

        return redirect()->intended();
    }

    private function notLinkedMessage(string $provider): string
    {
        return "Sign in with your password, then connect {$this->providerName($provider)} under Connected accounts at ".route('account.connections').'.';
    }

    private function failWebLogin(?string $returnTo, string $message): RedirectResponse
    {
        return $returnTo === null ? $this->refusePanelLogin($message) : $this->refuseHostedLogin(self::HOSTED_FAILURE);
    }

    private function refusePanelLogin(string $title, ?string $body = null): RedirectResponse
    {
        Notification::make()
            ->title($title)
            ->body($body)
            ->warning()
            ->persistent()
            ->send();

        return redirect('/admin/login');
    }

    private function refuseHostedLogin(string $message): RedirectResponse
    {
        return redirect()->route('login')->withErrors(['email' => $message]);
    }

    /**
     * Link social account to existing user
     */
    public function link(): JsonResponse
    {
        return response()->json([
            'error' => 'endpoint_retired',
            'error_description' => 'Social accounts are connected by the signed-in user at '.route('account.connections').'.',
        ], 410);
    }

    /**
     * Unlink social account
     */
    public function unlink(Request $request): JsonResponse
    {
        try {
            $user = $request->user();

            // Check if user has a password before unlinking social account
            if (! $user->hasPassword()) {
                return response()->json([
                    'success' => false,
                    'message' => 'Cannot unlink social account without setting a password first',
                ], 400);
            }

            $provider = $request->input('provider', $user->provider);

            if (! is_string($provider) || ! app(SocialAccountUnlinker::class)->unlink($user, $provider)) {
                return response()->json([
                    'success' => false,
                    'message' => 'Social account not found',
                ], 404);
            }

            return response()->json([
                'success' => true,
                'data' => null,
                'message' => 'Social account unlinked successfully',
            ]);
        } catch (\Exception $e) {
            Log::error('Failed to unlink social account', [
                'user_id' => $request->user()->id,
                'error' => $e->getMessage(),
            ]);

            report($e);

            return response()->json([
                'success' => false,
                'message' => 'Failed to unlink social account',
            ], 500);
        }
    }
}
