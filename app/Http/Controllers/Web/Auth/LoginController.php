<?php

namespace App\Http\Controllers\Web\Auth;

use App\Enums\LoginResult;
use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\Auth\AuthorizeReturnTo;
use App\Services\Auth\EmailConfirmation;
use App\Services\Auth\LoginGate;
use App\Services\Auth\PasswordLogin;
use App\Services\Auth\WebSignIn;
use App\Services\SocialAuthService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\View\View;

class LoginController extends Controller
{
    public function __construct(
        protected PasswordLogin $passwordLogin,
        protected SocialAuthService $socialAuth,
        protected WebSignIn $webSignIn,
    ) {}

    public function show(Request $request): View
    {
        return view('auth.login', ['socialProviders' => $this->socialProviders($request)]);
    }

    public function store(Request $request): RedirectResponse
    {
        $credentials = $request->validate([
            'email' => ['required', 'string', 'email'],
            'password' => ['required', 'string'],
        ]);
        $remember = $request->boolean('remember');

        $outcome = $this->passwordLogin->attempt($request, $credentials['email'], $credentials['password'], null);

        return match ($outcome->result) {
            LoginResult::Blocked => $this->refuse($request, LoginGate::blockedMessage($outcome->blockedResponse)),
            LoginResult::InvalidCredentials => $this->refuse($request, 'These credentials do not match our records.'),
            LoginResult::Inactive => $this->refuse($request, WebSignIn::DEACTIVATED_MESSAGE),
            LoginResult::EmailConfirmationRequired => $this->refuse($request, EmailConfirmation::MESSAGE),
            LoginResult::MfaRequired => $this->challengeMfa($request, $outcome->user, $remember),
            LoginResult::MfaSetupRequired => $this->requireMfaSetup($request, $outcome->user, $remember),
            LoginResult::Success => $this->signIn($request, $outcome->user, $remember),
        };
    }

    public function destroy(Request $request): RedirectResponse
    {
        Auth::guard('web')->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect('/');
    }

    /**
     * @return array<int, array{name: string, url: string}>
     */
    private function socialProviders(Request $request): array
    {
        $returnTo = AuthorizeReturnTo::sanitize($request->session()->get('url.intended'));

        if ($returnTo === null || ! config('services.hosted_social_login')) {
            return [];
        }

        $providers = [];

        foreach ($this->socialAuth->getAvailableProviders() as $key => $provider) {
            if ($provider['enabled'] && $key !== 'twitter') {
                $providers[] = [
                    'name' => (string) $provider['name'],
                    'url' => url('auth/social/'.rawurlencode($key)).'?'.http_build_query(['return_to' => $returnTo]),
                ];
            }
        }

        return $providers;
    }

    private function refuse(Request $request, string $message): RedirectResponse
    {
        return back()->withInput($request->only('email', 'remember'))->withErrors(['email' => $message]);
    }

    private function challengeMfa(Request $request, User $user, bool $remember): RedirectResponse
    {
        $this->webSignIn->beginMfaChallenge($request, $user, $remember);

        return redirect()->route('login.mfa');
    }

    private function requireMfaSetup(Request $request, User $user, bool $remember): RedirectResponse
    {
        $this->webSignIn->beginMfaSetup($request, $user, $remember);

        return redirect()->route('mfa.setup');
    }

    private function signIn(Request $request, User $user, bool $remember): RedirectResponse
    {
        $refusal = $this->webSignIn->signIn($request, $user, $remember);

        if ($refusal !== null) {
            return $this->refuse($request, $refusal);
        }

        return redirect()->intended('/');
    }
}
