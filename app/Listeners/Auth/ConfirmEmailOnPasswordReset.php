<?php

namespace App\Listeners\Auth;

use App\Models\User;
use Illuminate\Auth\Events\PasswordReset;

class ConfirmEmailOnPasswordReset
{
    public function handle(PasswordReset $event): void
    {
        if ($event->user instanceof User && $event->user->email_verified_at === null) {
            $event->user->update(['email_verified_at' => now()]);
        }
    }
}
