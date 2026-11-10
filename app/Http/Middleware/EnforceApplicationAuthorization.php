<?php

namespace App\Http\Middleware;

use App\Models\Application;
use App\Models\OAuthClient;
use App\Models\User;
use App\OAuth\AuthorizeErrorResponse;
use App\Services\Auth\WebSignIn;
use App\Services\AuthenticationLogService;
use App\Services\SSO\SsoAccessPolicy;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Symfony\Component\HttpFoundation\Response;

class EnforceApplicationAuthorization
{
    public function __construct(
        private readonly ClientRepository $clients,
        private readonly SsoAccessPolicy $accessPolicy,
        private readonly AuthenticationLogService $authenticationLog,
        private readonly SecurityHeaders $securityHeaders,
    ) {}

    /**
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->routeIs('passport.authorizations.*')) {
            return $next($request);
        }

        $user = $request->user(config('passport.guard'));

        if ($user instanceof User && WebSignIn::isDeactivated($user)) {
            return $this->withSecurityHeaders($request, $this->signOutDeactivated($request));
        }

        if (! $request->routeIs('passport.authorizations.authorize')) {
            return $next($request);
        }

        $clientId = $request->query('client_id');
        $client = is_string($clientId) ? $this->clients->findActive($clientId) : null;
        $application = $client instanceof OAuthClient ? $client->application : null;

        if ($client === null) {
            return $next($request);
        }

        if ($application === null || ! $application->is_active) {
            return $this->withSecurityHeaders($request, response()->json([
                'error' => 'invalid_client',
                'error_description' => 'Client authentication failed',
            ], 401));
        }

        if (! $user instanceof User) {
            return $next($request);
        }

        if (! $this->accessPolicy->userCanAccessApplication($user, $application)) {
            return $this->withSecurityHeaders($request, $this->denyAccess($request, $user, $application));
        }

        if ($application->requiresPkce() && ! $this->hasValidS256Challenge($request)) {
            return $this->withSecurityHeaders($request, $this->rejectMissingS256Pkce($request, $client));
        }

        return $next($request);
    }

    private function hasValidS256Challenge(Request $request): bool
    {
        $challenge = $request->query('code_challenge');

        return $request->query('code_challenge_method') === 'S256'
            && is_string($challenge)
            && preg_match('/^[A-Za-z0-9\-._~]{43,128}$/', $challenge) === 1;
    }

    private function withSecurityHeaders(Request $request, Response $response): Response
    {
        return $this->securityHeaders->handle($request, fn (): Response => $response);
    }

    private function denyAccess(Request $request, User $user, Application $application): Response
    {
        $this->authenticationLog->logAuthenticationEvent($user, 'oauth_access_denied', [
            'application_id' => $application->id,
            'client_id' => $application->client_id,
        ], $request, false);

        return response()->view('oauth.access-denied', ['application' => $application], 403);
    }

    private function signOutDeactivated(Request $request): Response
    {
        Auth::guard(config('passport.guard'))->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->route('login')->withErrors(['email' => WebSignIn::DEACTIVATED_MESSAGE]);
    }

    private function rejectMissingS256Pkce(Request $request, Client $client): Response
    {
        return AuthorizeErrorResponse::for($request, $client, ['error' => 'invalid_request', 'error_description' => 'S256 PKCE required']);
    }
}
