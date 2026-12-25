<?php

namespace App\Services\Auth;

use App\Models\User;
use App\Notifications\EmailConfirmationNotification;
use App\Services\AuthenticationLogService;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\URL;

class EmailConfirmation
{
    public const int LINK_HOURS = 24;

    public const string ERROR = 'email_confirmation_required';

    public const string MESSAGE = 'Confirm your email address before you sign in. We have sent you a link that is valid for 24 hours.';

    public const string CONFIRMED_MESSAGE = 'Your email address is confirmed. You can sign in now.';

    public const string INVALID_LINK_MESSAGE = 'This confirmation link is not valid or has expired. Sign in with your password to get a new one.';

    private const int SECONDS_BETWEEN_MAILS = 300;

    public function __construct(private readonly AuthenticationLogService $authLog) {}

    public static function link(User $user): string
    {
        $path = URL::temporarySignedRoute('email.confirm', now()->addHours(self::LINK_HOURS), ['user' => $user->id, 'hash' => self::hash($user)], absolute: false);

        // The host of the current request can be forged
        return rtrim((string) config('app.url'), '/').$path;
    }

    public static function hash(User $user): string
    {
        return hash('sha256', $user->email);
    }

    /**
     * Whether the sign-in of a user who has proven who they are must wait for the confirmation. Sends the link again.
     */
    public function refuses(User $user): bool
    {
        if (! $user->must_confirm_email) {
            return false;
        }

        $this->authLog->logAuthenticationEvent($user, self::ERROR, [], request(), false);
        $this->sendLink($user);

        return true;
    }

    public function sendLink(User $user): void
    {
        RateLimiter::attempt(
            "email-confirmation:{$user->id}:".self::hash($user),
            1,
            fn () => $user->notify(new EmailConfirmationNotification),
            self::SECONDS_BETWEEN_MAILS,
        );
    }

    /**
     * Confirms the email the user was loaded with; false when it has changed since.
     */
    public function confirm(User $user): bool
    {
        return DB::transaction(fn (): bool => User::whereKey($user->id)->where('email', $user->email)->lockForUpdate()->exists()
            && $user->update(['email_verified_at' => now()]));
    }

    public static function response(): JsonResponse
    {
        return response()->json([
            'message' => self::MESSAGE,
            'error' => self::ERROR,
            'error_description' => self::MESSAGE,
        ], 403);
    }
}
