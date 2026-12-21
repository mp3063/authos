<?php

namespace App\Http\Middleware;

use App\Models\User;
use App\Services\Auth\WebSignIn;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpFoundation\Response;

class EndStaleWebSessions
{
    /**
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->hasSession()) {
            return $next($request);
        }

        $user = Auth::guard('web')->user();

        if ($user instanceof User && (int) $request->session()->get(WebSignIn::SESSION_VERSION_KEY) !== (int) $user->session_version) {
            Auth::guard('web')->logoutCurrentDevice();
            $request->session()->invalidate();
            $request->session()->regenerateToken();
        }

        return $next($request);
    }
}
