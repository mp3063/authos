<?php

namespace App\Listeners\Auth;

use App\Models\User;
use App\Services\Auth\WebSignIn;
use Illuminate\Auth\Events\Login;
use Illuminate\Support\Facades\Session;

class StampSessionVersion
{
    public function handle(Login $event): void
    {
        if ($event->guard === 'web' && $event->user instanceof User) {
            Session::put([
                WebSignIn::SESSION_VERSION_KEY => (int) $event->user->session_version,
                WebSignIn::LAST_ACTIVITY_KEY => now()->timestamp,
            ]);
        }
    }
}
