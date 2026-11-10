<?php

namespace App\Services\Auth;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class WebSignIn
{
    public function __construct(protected PasswordLogin $passwordLogin) {}

    public function signIn(Request $request, User $user, bool $remember): void
    {
        Auth::guard('web')->login($user, $remember);
        $request->session()->regenerate();
        $request->session()->put('auth_time', now()->timestamp);

        $this->passwordLogin->completeSuccessfulLogin($request, $user, null, []);
    }
}
