<?php

namespace App\Services\Auth;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class WebSignIn
{
    public function __construct(
        protected PasswordLogin $passwordLogin,
        protected MfaChallengeStore $mfaChallenges,
        protected LoginFailureRecorder $failures,
        protected EmailConfirmation $emailConfirmation,
    ) {}

    public const string DEACTIVATED_MESSAGE = 'This account has been deactivated.';

    public const string SESSION_VERSION_KEY = 'auth.session_version';

    public const string LAST_ACTIVITY_KEY = 'auth.last_activity_at';

    public const int MFA_SETUP_MINUTES = 10;

    /**
     * @param  array<string, mixed>  $logContext
     * @return ?string why the user was refused; null when the user is signed in
     */
    public function signIn(Request $request, User $user, bool $remember, array $logContext = []): ?string
    {
        if (self::isDeactivated($user)) {
            $this->recordDeactivated($request, $user);

            return self::DEACTIVATED_MESSAGE;
        }

        if ($this->emailConfirmation->refuses($user)) {
            return EmailConfirmation::MESSAGE;
        }

        Auth::guard('web')->login($user, $remember);
        $request->session()->regenerate();
        $request->session()->put('auth_time', now()->timestamp);

        $this->passwordLogin->completeSuccessfulLogin($request, $user, null, [], $logContext);

        return null;
    }

    public function recordDeactivated(Request $request, User $user): void
    {
        $this->failures->record($request, $user->email, $user, null, 'account_inactive', 'login_blocked');
    }

    public static function inactiveResponse(): JsonResponse
    {
        return response()->json([
            'message' => 'Account is inactive',
            'error' => 'account_inactive',
            'error_description' => self::DEACTIVATED_MESSAGE,
        ], 403);
    }

    public static function signOutDeactivated(Request $request): RedirectResponse
    {
        Auth::guard('web')->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->route('login')->withErrors(['email' => self::DEACTIVATED_MESSAGE]);
    }

    public static function isDeactivated(User $user): bool
    {
        return $user->isDeactivated();
    }

    public function beginMfaChallenge(Request $request, User $user, bool $remember): void
    {
        $request->session()->put([
            'login.mfa_challenge' => $this->mfaChallenges->create($user),
            'login.remember' => $remember,
        ]);
    }

    public function beginMfaSetup(Request $request, User $user, bool $remember): void
    {
        $request->session()->forget('login.mfa_setup_begun');
        $request->session()->put([
            'login.mfa_setup_user_id' => $user->id,
            'login.mfa_setup_session_version' => $user->currentSessionVersion(),
            'login.mfa_setup_expires_at' => now()->addMinutes(self::MFA_SETUP_MINUTES)->timestamp,
            'login.mfa_setup_attempts' => 0,
            'login.remember' => $remember,
        ]);
    }
}
