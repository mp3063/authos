<?php

namespace App\Providers;

use App\Http\Middleware\SecurityHeaders;
use App\Http\Responses\AuthorizationViewResponse as CustomAuthorizationViewResponse;
use App\Models\Application;
use App\Models\OAuthClient;
use App\Models\Organization;
use App\Models\Permission;
use App\Models\Role;
use App\Models\User;
use App\Models\Webhook;
use App\OAuth\AccessToken;
use App\OAuth\IdTokenClaims;
use App\OAuth\IdTokenResponse;
use App\OAuth\OidcAuthCodeRepository;
use App\OAuth\PasswordGrantUserRepository;
use App\OAuth\RefreshTokenRepository;
use App\Observers\ApplicationObserver;
use App\Observers\CachedDefinitionObserver;
use App\Observers\OrganizationObserver;
use App\Observers\UserObserver;
use App\Observers\WebhookObserver;
use App\Repositories\ApplicationRepository;
use App\Repositories\Contracts\ApplicationRepositoryInterface;
use App\Repositories\Contracts\OrganizationRepositoryInterface;
use App\Repositories\Contracts\UserRepositoryInterface;
use App\Repositories\OrganizationRepository;
use App\Repositories\UserRepository;
use App\Rules\MemberPassword;
use App\Services\Auth\BreachedPasswordVerifier;
use App\Services\Auth\EmailUserProvider;
use App\Services\Auth\LoginBrandingResolver;
use App\Services\Auth\Socialite\StatelessPkceTwitterProvider;
use App\Services\PerformanceMonitoringService;
use Closure;
use Filament\Forms\Components\TextInput;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Foundation\Application as ApplicationContract;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Client\Factory as HttpFactory;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Mail\Markdown;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\View;
use Illuminate\Support\ServiceProvider;
use Illuminate\Validation\Rules\Password;
use Laravel\Fortify\Fortify;
use Laravel\Passkeys\Passkeys;
use Laravel\Passport\Bridge\AuthCodeRepository;
use Laravel\Passport\Bridge\RefreshTokenRepository as PassportRefreshTokenRepository;
use Laravel\Passport\Bridge\UserRepository as PassportUserRepository;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Contracts\AuthorizationViewResponse;
use Laravel\Passport\Passport;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\Two\LinkedInOpenIdProvider;
use Spatie\Permission\PermissionRegistrar;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        Passport::$deviceCodeGrantEnabled = false;
        Fortify::ignoreRoutes();
        Passkeys::ignoreRoutes();

        // Register repositories
        $this->app->bind(UserRepositoryInterface::class, UserRepository::class);
        $this->app->bind(OrganizationRepositoryInterface::class, OrganizationRepository::class);
        $this->app->bind(ApplicationRepositoryInterface::class, ApplicationRepository::class);

        // Bind Laravel Passport contracts
        $this->app->bind(AuthorizationViewResponse::class, CustomAuthorizationViewResponse::class);

        $this->app->singleton(ClientRepository::class, \App\OAuth\ClientRepository::class);
        $this->app->bind(AuthCodeRepository::class, OidcAuthCodeRepository::class);
        $this->app->bind(PassportUserRepository::class, PasswordGrantUserRepository::class);
        $this->app->bind(PassportRefreshTokenRepository::class, RefreshTokenRepository::class);
        Passport::useAuthorizationServerResponseType(new IdTokenResponse(app(IdTokenClaims::class)));

        $this->app->extend(UncompromisedVerifier::class, fn () => new BreachedPasswordVerifier(app(HttpFactory::class), 3));

        // Performance optimization services
        $this->app->singleton(PerformanceMonitoringService::class);

        // Note: Passport routes are automatically registered
        // We don't call Passport::ignoreRoutes() so OAuth endpoints are available
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        Model::preventLazyLoading(! app()->isProduction());

        Password::defaults(fn () => MemberPassword::for(null));

        Auth::provider('eloquent', fn (ApplicationContract $app, array $config) => new EmailUserProvider($app->make('hash'), $config['model']));

        TextInput::configureUsing(function (TextInput $input): void {
            if ($input->getName() === 'email') {
                $input->mutateStateForValidationUsing(fn (mixed $state): mixed => is_string($state) ? User::normalizeEmail($state) : $state);
            }
        });

        View::composer('layouts.auth', function ($view) {
            $branding = app(LoginBrandingResolver::class)->forRequest(request());
            $color = $branding?->primary_color;

            $view->with([
                'branding' => $branding,
                'brandColor' => is_string($color) && preg_match('/^#[0-9a-fA-F]{3,8}$/', $color) ? $color : null,
                'cspNonce' => SecurityHeaders::nonce(request()),
                'brandName' => $branding?->organization?->name,
            ]);
        });

        // Register model observers for cache invalidation
        User::observe(UserObserver::class);
        Organization::observe(OrganizationObserver::class);
        Application::observe(ApplicationObserver::class);
        Role::observe(CachedDefinitionObserver::class);
        Permission::observe(CachedDefinitionObserver::class);
        Webhook::observe(WebhookObserver::class);

        $resetPermissionTeam = fn () => app(PermissionRegistrar::class)->setPermissionsTeamId(null);
        $this->app->terminating($resetPermissionTeam);
        Queue::before($resetPermissionTeam);
        Queue::after($resetPermissionTeam);
        Queue::failing($resetPermissionTeam);

        Markdown::withSecuredEncoding();

        // Configure rate limiting
        RateLimiter::for('api', function (Request $request) {
            return Limit::perMinute(60)->by($request->user()?->id ?: $request->ip());
        });

        RateLimiter::for('auth', function (Request $request) {
            return Limit::perMinute(10)->by($request->ip());
        });

        RateLimiter::for('hosted-login', fn (Request $request) => [
            Limit::perMinute(5)->by('hosted-login:'.strtolower(is_string($request->input('email')) ? $request->input('email') : '').'|'.$request->ip())->response($this->hostedTooManyAttempts('email')),
            Limit::perMinute(20)->by('hosted-login-ip:'.$request->ip())->response($this->hostedTooManyAttempts('email')),
        ]);

        RateLimiter::for('confirm-password', fn (Request $request) => [
            Limit::perMinute(5)->by('confirm-password:'.$request->user()?->getAuthIdentifier())->response($this->hostedTooManyAttempts('password')),
            Limit::perMinute(20)->by('confirm-password-ip:'.$request->ip())->response($this->hostedTooManyAttempts('password')),
        ]);

        RateLimiter::for('confirm-email', fn (Request $request) => [
            Limit::perMinute(5)->by('confirm-email:'.($request->hasValidRelativeSignature() ? $request->route('user') : 'invalid|'.$request->ip()))->response($this->hostedTooManyAttempts('password')),
            Limit::perMinute(20)->by('confirm-email-ip:'.$request->ip())->response($this->hostedTooManyAttempts('password')),
        ]);

        RateLimiter::for('hosted-mfa', fn (Request $request) => Limit::perMinute(10)
            ->by('hosted-mfa:'.($request->session()->get('login.mfa_challenge') ?? $request->ip()))
            ->response($this->hostedTooManyAttempts('code')));

        RateLimiter::for('hosted-mfa-setup', fn (Request $request) => Limit::perMinute(10)
            ->by('hosted-mfa-setup:'.($request->session()->get('login.mfa_setup_user_id') ?? $request->ip()))
            ->response($this->hostedTooManyAttempts('code')));

        RateLimiter::for('oauth', function (Request $request) {
            return Limit::perMinute(20)->by($request->ip());
        });

        // Configure OAuth token lifetimes
        Passport::tokensExpireIn(now()->addDays(15));
        Passport::refreshTokensExpireIn(now()->addDays(30));
        Passport::personalAccessTokensExpireIn(now()->addMonths(6));

        // Enable password grant type
        Passport::enablePasswordGrant();

        // Configure OAuth routes - We'll use custom routes for PKCE integration
        // Passport routes are available but we extend them with middleware

        // Configure OpenID Connect scopes
        Passport::tokensCan(config('passport.scopes'));

        Passport::defaultScopes(['openid']);

        Passport::useClientModel(OAuthClient::class);
        Passport::useAccessTokenEntity(AccessToken::class);

        Socialite::extend('twitter', fn (): StatelessPkceTwitterProvider => Socialite::buildProvider(StatelessPkceTwitterProvider::class, config('services.twitter')));
        Socialite::extend('linkedin', fn (): LinkedInOpenIdProvider => Socialite::buildProvider(LinkedInOpenIdProvider::class, config('services.linkedin')));
    }

    /**
     * @return Closure(Request, array<string, string>): RedirectResponse
     */
    private function hostedTooManyAttempts(string $field): Closure
    {
        return fn (Request $request, array $headers): RedirectResponse => back()
            ->withInput($request->except('password', 'code'))
            ->withErrors([$field => 'Too many attempts. Try again in '.($headers['Retry-After'] ?? 60).' seconds.']);
    }
}
