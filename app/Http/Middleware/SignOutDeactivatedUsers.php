<?php

namespace App\Http\Middleware;

use App\Models\User;
use App\Services\Auth\WebSignIn;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class SignOutDeactivatedUsers
{
    /**
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user('web');

        return $user instanceof User && WebSignIn::isDeactivated($user)
            ? WebSignIn::signOutDeactivated($request)
            : $next($request);
    }
}
