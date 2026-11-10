<?php

namespace App\Http\Middleware;

use App\Models\User;
use Closure;
use Filament\Facades\Filament;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpFoundation\Response;

class EnsureOrganizationMfaIsSetUp
{
    /**
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $user = Auth::guard('web')->user();

        if (! ($user instanceof User && $user->mustSetUpMfa())) {
            return $next($request);
        }

        $inPanel = $request->is('admin', 'admin/*');

        if (! $inPanel) {
            Auth::guard('web')->logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();
        }

        if ($request->isMethod('GET')) {
            redirect()->setIntendedUrl($request->fullUrl());
        }

        return $inPanel
            ? redirect()->to(Filament::getSetUpRequiredMultiFactorAuthenticationUrl())
            : redirect()->route('login');
    }
}
