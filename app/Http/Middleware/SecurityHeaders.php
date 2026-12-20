<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Vite;
use Symfony\Component\HttpFoundation\Response;

class SecurityHeaders
{
    public function handle(Request $request, Closure $next): Response
    {
        self::nonce($request);

        $response = $next($request);

        if (! config('app.security_headers_enabled', true)) {
            return $response;
        }

        // Standard Security Headers
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('X-XSS-Protection', '1; mode=block');
        $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');

        // HSTS Header for HTTPS connections
        if ($request->isSecure()) {
            $response->headers->set(
                'Strict-Transport-Security',
                'max-age=31536000; includeSubDomains; preload'
            );
        }

        // Permissions-Policy (Feature-Policy replacement)
        $permissionsPolicy = [
            'camera=()',
            'microphone=()',
            'geolocation=()',
            'payment=()',
            'usb=()',
            'magnetometer=()',
            'gyroscope=()',
            'accelerometer=()',
        ];
        $response->headers->set('Permissions-Policy', implode(', ', $permissionsPolicy));

        // Content Security Policy - Strict configuration
        $csp = $this->getContentSecurityPolicy($request);
        $response->headers->set('Content-Security-Policy', implode('; ', $csp));

        // OAuth-specific security headers
        if ($this->isOAuthEndpoint($request)) {
            $response->headers->set('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
            $response->headers->set('Pragma', 'no-cache');
            $response->headers->set('Referrer-Policy', 'no-referrer');
        }

        // API endpoint security headers
        if ($request->is('api/*')) {
            $response->headers->set('X-Content-Type-Options', 'nosniff');
            $response->headers->set('Cache-Control', 'no-store, max-age=0');
        }

        return $response;
    }

    protected function getContentSecurityPolicy(Request $request): array
    {
        $dev = $this->devSources($request);

        // Base CSP for all requests
        $csp = [
            "default-src 'self'",
            "script-src 'self'{$dev['assets']}",
            "style-src 'self'{$this->styleNonce($request)} https://fonts.bunny.net{$dev['assets']}",
            "img-src 'self' data: https:",
            "font-src 'self' data: https://fonts.bunny.net",
            "connect-src 'self'{$dev['connect']}",
            "frame-ancestors 'none'",
            "base-uri 'self'",
        ];

        if (! $this->isHostedAuthRoute($request)) {
            $csp[] = "form-action 'self'";
        }

        // Only upgrade insecure requests in production (breaks local HTTP dev)
        if (app()->isProduction()) {
            $csp[] = 'upgrade-insecure-requests';
        }

        if ($request->is('admin', 'admin/*')) {
            $nonce = $request->attributes->get('csp_nonce');

            $csp = [
                "default-src 'self'",
                "script-src 'self' 'nonce-{$nonce}' 'unsafe-eval'{$dev['assets']}",
                "style-src 'self' 'unsafe-inline'{$dev['assets']}",
                "img-src 'self' data: https://ui-avatars.com https://*.googleusercontent.com https://avatars.githubusercontent.com https://*.fbsbx.com https://*.fbcdn.net https://pbs.twimg.com https://abs.twimg.com https://media.licdn.com https://secure.gravatar.com https://s.gravatar.com https://cdn.auth0.com",
                "font-src 'self' data:",
                "connect-src 'self'{$dev['connect']}",
                "frame-ancestors 'none'",
                "base-uri 'self'",
                "form-action 'self'",
            ];
        }

        return $csp;
    }

    public static function nonce(Request $request): ?string
    {
        if ($request->is('api/*')) {
            return null;
        }

        if (! $request->attributes->has('csp_nonce')) {
            $request->attributes->set('csp_nonce', base64_encode(random_bytes(16)));
            Vite::useCspNonce($request->attributes->get('csp_nonce'));
        }

        return $request->attributes->get('csp_nonce');
    }

    public static function viteDevOrigin(): ?string
    {
        if (! Vite::isRunningHot()) {
            return null;
        }

        $url = parse_url(trim((string) file_get_contents(Vite::hotFile())));

        if (! is_array($url) || ! in_array($url['scheme'] ?? null, ['http', 'https'], true) || ! isset($url['host'])) {
            return null;
        }

        return $url['scheme'].'://'.$url['host'].(isset($url['port']) ? ':'.$url['port'] : '');
    }

    /**
     * @return array{assets: string, connect: string}
     */
    protected function devSources(Request $request): array
    {
        $origin = $request->is('api/*') ? null : self::viteDevOrigin();

        if ($origin === null) {
            return ['assets' => '', 'connect' => ''];
        }

        $scheme = strstr($origin, '://', true);

        if (str_contains($origin, '://[')) {
            return ['assets' => " {$scheme}:", 'connect' => ' '.preg_replace('/^http/', 'ws', $scheme).':'];
        }

        return ['assets' => " {$origin}", 'connect' => " {$origin} ".preg_replace('/^http/', 'ws', $origin)];
    }

    protected function styleNonce(Request $request): string
    {
        $nonce = $request->attributes->get('csp_nonce');

        return $nonce ? " 'nonce-{$nonce}'" : '';
    }

    protected function isHostedAuthRoute(Request $request): bool
    {
        return $request->is('login', 'login/*', 'mfa/*', 'oauth/authorize', 'oauth/authorize/*', 'oauth/logout', 'oauth/logout/*', 'account/connections', 'account/connections/*');
    }

    protected function isOAuthEndpoint(Request $request): bool
    {
        return $request->is('oauth/*') ||
               $request->is('api/oauth/*') ||
               $request->is('.well-known/*') ||
               $request->is('api/.well-known/*');
    }
}
