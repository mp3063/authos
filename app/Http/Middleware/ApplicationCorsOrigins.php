<?php

namespace App\Http\Middleware;

use App\Services\OAuth\ApplicationOrigins;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class ApplicationCorsOrigins
{
    public function __construct(private ApplicationOrigins $origins) {}

    /**
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $configured = (array) config('cors.allowed_origins', []);

        if (! $request->headers->has('Origin') || in_array('*', $configured, true) || ! $request->is('oauth/*', '.well-known/*', 'api/v1/oauth/*')) {
            return $next($request);
        }

        config(['cors.allowed_origins' => array_values(array_unique([...$configured, ...$this->origins->all()]))]);

        try {
            return $next($request);
        } finally {
            config(['cors.allowed_origins' => $configured]);
        }
    }
}
