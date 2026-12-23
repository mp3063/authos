<?php

namespace App\Http\Middleware;

use App\Models\Organization;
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

        if (! $user instanceof User) {
            return $next($request);
        }

        if ((int) $request->session()->get(WebSignIn::SESSION_VERSION_KEY) !== (int) $user->session_version || $this->hasTimedOut($request, $user)) {
            Auth::guard('web')->logoutCurrentDevice();
            $request->session()->invalidate();
            $request->session()->regenerateToken();
        } elseif (! $this->onlyPolls($request) || ! $request->session()->has(WebSignIn::LAST_ACTIVITY_KEY)) {
            $request->session()->put(WebSignIn::LAST_ACTIVITY_KEY, now()->timestamp);
        }

        return $next($request);
    }

    private function hasTimedOut(Request $request, User $user): bool
    {
        $organization = $user->organization;
        $timeout = $organization instanceof Organization ? $organization->sessionTimeout() : null;

        if ($timeout === null) {
            return false;
        }

        $lastActivity = (int) $request->session()->get(WebSignIn::LAST_ACTIVITY_KEY, now()->timestamp);

        return Auth::guard('web')->viaRemember() || now()->timestamp - $lastActivity > $timeout;
    }

    private function onlyPolls(Request $request): bool
    {
        if (! $request->hasHeader('X-Livewire') || collect($request->input('components.*.updates'))->contains(fn (mixed $updates): bool => $updates !== [])) {
            return false;
        }

        [$polls, $others] = collect($request->input('components.*.calls'))->flatten(1)->partition(fn (mixed $call): bool => data_get($call, 'metadata.type') === 'poll');

        // Livewire adds a $commit for every child with bindings to the poll of its parent.
        return $polls->isNotEmpty() && $others->every(fn (mixed $call): bool => data_get($call, 'method') === '$commit' && data_get($call, 'metadata.type') === null);
    }
}
