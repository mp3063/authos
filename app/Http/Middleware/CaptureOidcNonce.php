<?php

namespace App\Http\Middleware;

use App\OAuth\AuthorizeErrorResponse;
use Closure;
use Illuminate\Http\Request;
use Laravel\Passport\ClientRepository;
use Symfony\Component\HttpFoundation\Response;

class CaptureOidcNonce
{
    public function __construct(
        private readonly ClientRepository $clients,
        private readonly SecurityHeaders $securityHeaders,
    ) {}

    /**
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->routeIs('passport.authorizations.authorize')) {
            return $next($request);
        }

        $nonce = $request->query('nonce');

        if ($nonce !== null && (! is_string($nonce) || strlen($nonce) > 255)) {
            return $this->securityHeaders->handle($request, fn (): Response => $this->rejectInvalidNonce($request));
        }

        $request->attributes->set('oidc.nonce', $nonce);
        $authTokenBefore = $request->session()->get('authToken');

        $response = $next($request);

        $authTokenAfter = $request->session()->get('authToken');

        if ($authTokenAfter !== null && $authTokenAfter !== $authTokenBefore) {
            $nonce === null
                ? $request->session()->forget('oidc.nonce')
                : $request->session()->put('oidc.nonce', $nonce);
        }

        return $response;
    }

    private function rejectInvalidNonce(Request $request): Response
    {
        $clientId = $request->query('client_id');
        $client = is_string($clientId) ? $this->clients->findActive($clientId) : null;

        return AuthorizeErrorResponse::for($request, $client, ['error' => 'invalid_request', 'error_description' => 'Invalid nonce']);
    }
}
