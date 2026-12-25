<?php

namespace App\Listeners\Auth;

use App\Models\User;
use App\Services\Auth\EmailConfirmation;
use App\Services\Auth\SocialAccountUnlinker;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Support\Facades\DB;

class ConfirmEmailOnPasswordReset
{
    public function __construct(private EmailConfirmation $confirmation, private SocialAccountUnlinker $unlinker) {}

    public function handle(PasswordReset $event): void
    {
        $user = $event->user;

        if ($user instanceof User && $user->email_verified_at === null) {
            DB::transaction(fn () => $this->confirm($user));
        }
    }

    private function confirm(User $user): void
    {
        if (! $this->confirmation->confirm($user)) {
            return;
        }

        // Whoever used the account before may not have owned the mailbox, so their providers must not open it any more.
        $user->socialAccounts()->pluck('provider')->push($user->provider)->filter()->unique()
            ->each(fn (string $provider): bool => $this->unlinker->unlink($user, $provider));
    }
}
