<?php

namespace App\Http\Controllers\Web\Auth;

use App\Enums\LoginResult;
use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\Auth\MfaChallengeStore;
use App\Services\Auth\PasswordLogin;
use App\Services\Auth\WebSignIn;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\View\View;

class LoginController extends Controller
{
    public function __construct(
        protected PasswordLogin $passwordLogin,
        protected MfaChallengeStore $mfaChallenges,
        protected WebSignIn $webSignIn,
    ) {}

    public function show(): View
    {
        return view('auth.login');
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
            LoginResult::Blocked => $this->refuse($request, $this->blockedMessage($outcome->blockedResponse)),
            LoginResult::InvalidCredentials => $this->refuse($request, 'These credentials do not match our records.'),
            LoginResult::Inactive => $this->refuse($request, 'This account has been deactivated.'),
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

    private function refuse(Request $request, string $message): RedirectResponse
    {
        return back()->withInput($request->only('email', 'remember'))->withErrors(['email' => $message]);
    }

    private function blockedMessage(JsonResponse $blockedResponse): string
    {
        $message = $blockedResponse->getData(true)['message'] ?? null;

        return is_string($message) && $message !== '' ? $message : 'Too many attempts. Please try again later.';
    }

    private function challengeMfa(Request $request, User $user, bool $remember): RedirectResponse
    {
        $request->session()->put([
            'login.mfa_challenge' => $this->mfaChallenges->create($user),
            'login.remember' => $remember,
        ]);

        return redirect()->route('login.mfa');
    }

    private function requireMfaSetup(Request $request, User $user, bool $remember): RedirectResponse
    {
        $request->session()->forget('login.mfa_setup_begun');
        $request->session()->put([
            'login.mfa_setup_user_id' => $user->id,
            'login.remember' => $remember,
        ]);

        return redirect()->route('mfa.setup');
    }

    private function signIn(Request $request, User $user, bool $remember): RedirectResponse
    {
        $this->webSignIn->signIn($request, $user, $remember);

        return redirect()->intended('/');
    }
}
