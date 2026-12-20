<?php

namespace App\Http\Middleware;

use App\Models\User;
use App\Services\Auth\WebSignIn;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class RejectInactiveApiUsers
{
    /**
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user('api');

        if ($user instanceof User && $user->isDeactivated()) {
            return WebSignIn::inactiveResponse();
        }

        return $next($request);
    }
}
