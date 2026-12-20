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
        $configured = (array) config('cors.configured_origins', []);

        if ($request->headers->has('Origin') && ! in_array('*', $configured, true)) {
            config(['cors.allowed_origins' => array_values(array_unique([...$configured, ...$this->origins->all()]))]);
        }

        return $next($request);
    }
}
