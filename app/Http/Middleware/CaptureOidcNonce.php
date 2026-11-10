<?php

namespace App\Http\Middleware;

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

        if ($nonce === null) {
            $request->session()->forget('oidc.nonce');

            return $next($request);
        }

        if (! is_string($nonce) || strlen($nonce) > 255) {
            $request->session()->forget('oidc.nonce');

            return $this->securityHeaders->handle($request, fn (): Response => $this->rejectInvalidNonce($request));
        }

        $request->session()->put('oidc.nonce', $nonce);

        return $next($request);
    }

    private function rejectInvalidNonce(Request $request): Response
    {
        $error = ['error' => 'invalid_request', 'error_description' => 'Invalid nonce'];
        $clientId = $request->query('client_id');
        $client = is_string($clientId) ? $this->clients->findActive($clientId) : null;
        $redirectUri = $request->query('redirect_uri');

        if ($client === null || ! is_string($redirectUri) || ! in_array($redirectUri, $client->redirect_uris, true)) {
            return response()->json($error, 400);
        }

        $state = $request->query('state');

        if (is_string($state)) {
            $error['state'] = $state;
        }

        $separator = str_contains($redirectUri, '?') ? '&' : '?';

        return redirect()->away($redirectUri.$separator.http_build_query($error, '', '&', PHP_QUERY_RFC3986));
    }
}
