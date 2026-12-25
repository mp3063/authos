<?php

namespace App\Http\Controllers\Web\Auth;

use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\Auth\LoginFailureRecorder;
use App\Services\Auth\LoginGate;
use App\Services\Auth\MfaChallengeStore;
use App\Services\Auth\MfaCodeVerifier;
use App\Services\Auth\WebSignIn;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\View\View;

class MfaChallengeController extends Controller
{
    private const int MAX_ATTEMPTS = 5;

    public function __construct(
        protected MfaChallengeStore $challenges,
        protected MfaCodeVerifier $codeVerifier,
        protected WebSignIn $webSignIn,
        protected LoginGate $loginGate,
        protected LoginFailureRecorder $failures,
    ) {}

    public function show(Request $request): View|RedirectResponse
    {
        if ($this->pendingChallenge($request) === null) {
            return redirect()->route('login');
        }

        return view('auth.mfa-challenge');
    }

    public function store(Request $request): RedirectResponse
    {
        MfaCodeVerifier::normalizeInput($request, 'code');

        $validated = $request->validate([
            'code' => ['required', 'string', 'max:64'],
        ]);

        $challenge = $this->pendingChallenge($request);
        $user = $challenge === null ? null : $this->challenges->user($challenge);

        if ($user === null) {
            return $this->restart($request, 'Your sign-in has expired. Please sign in again.');
        }

        $blockedResponse = $this->loginGate->blockedResponse($request, $user->email, null);

        if ($blockedResponse !== null) {
            return $this->restart($request, LoginGate::blockedMessage($blockedResponse));
        }

        $attempts = $this->challenges->recordAttempt($request->session()->get('login.mfa_challenge'));

        if ($attempts > self::MAX_ATTEMPTS) {
            return $this->restart($request, 'Too many attempts. Please sign in again.');
        }

        $method = preg_match('/^\d{6}$/', $validated['code']) === 1 ? 'totp' : 'recovery_code';

        if (! $this->verify($user, $validated['code'], $method)) {
            $this->failures->record($request, $user->email, $user, null, 'mfa_invalid_code', 'mfa_verification_failed', ['method' => $method]);

            if ($attempts >= self::MAX_ATTEMPTS) {
                return $this->restart($request, 'Too many attempts. Please sign in again.');
            }

            return back()->withErrors(['code' => 'The verification code is invalid.']);
        }

        $remember = (bool) $request->session()->get('login.remember', false);
        $this->forgetChallenge($request);

        $refusal = $this->webSignIn->signIn($request, $user, $remember, ['mfa_verified' => true, 'method' => $method]);

        if ($refusal !== null) {
            return redirect()->route('login')->withErrors(['email' => $refusal]);
        }

        return redirect()->intended('/');
    }

    /**
     * @return ?array{user_id: int}
     */
    private function pendingChallenge(Request $request): ?array
    {
        $token = $request->session()->get('login.mfa_challenge');
        $encrypted = is_string($token) ? $this->challenges->get($token) : null;

        if (! $encrypted) {
            return null;
        }

        try {
            return decrypt($encrypted);
        } catch (DecryptException) {
            return null;
        }
    }

    private function verify(User $user, string $code, string $method): bool
    {
        return $method === 'totp'
            ? $this->codeVerifier->verifyTotpCode($user, $code)
            : $this->codeVerifier->verifyAndConsumeRecoveryCode($user, $code);
    }

    private function restart(Request $request, string $message): RedirectResponse
    {
        $this->forgetChallenge($request);

        return redirect()->route('login')->withErrors(['email' => $message]);
    }

    private function forgetChallenge(Request $request): void
    {
        $token = $request->session()->pull('login.mfa_challenge');
        $request->session()->forget('login.remember');

        if (is_string($token)) {
            $this->challenges->forget($token);
        }
    }
}
