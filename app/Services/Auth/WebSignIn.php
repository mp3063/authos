<?php

namespace App\Services\Auth;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class WebSignIn
{
    public function __construct(
        protected PasswordLogin $passwordLogin,
        protected MfaChallengeStore $mfaChallenges,
    ) {}

    public const string DEACTIVATED_MESSAGE = 'This account has been deactivated.';

    public const int MFA_SETUP_MINUTES = 10;

    public function signIn(Request $request, User $user, bool $remember): bool
    {
        if (self::isDeactivated($user)) {
            return false;
        }

        Auth::guard('web')->login($user, $remember);
        $request->session()->regenerate();
        $request->session()->put('auth_time', now()->timestamp);

        $this->passwordLogin->completeSuccessfulLogin($request, $user, null, []);

        return true;
    }

    public static function inactiveResponse(): JsonResponse
    {
        return response()->json([
            'message' => 'Account is inactive',
            'error' => 'account_inactive',
            'error_description' => self::DEACTIVATED_MESSAGE,
        ], 403);
    }

    public static function isDeactivated(User $user): bool
    {
        return isset($user->is_active) && ! $user->is_active;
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
            'login.mfa_setup_expires_at' => now()->addMinutes(self::MFA_SETUP_MINUTES)->timestamp,
            'login.mfa_setup_attempts' => 0,
            'login.remember' => $remember,
        ]);
    }
}
