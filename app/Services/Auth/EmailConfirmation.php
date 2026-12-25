<?php

namespace App\Services\Auth;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class EmailConfirmation
{
    /**
     * Confirms the email the user was loaded with; false when it has changed since.
     */
    public function confirm(User $user): bool
    {
        return DB::transaction(fn (): bool => User::whereKey($user->id)->where('email', $user->email)->lockForUpdate()->exists()
            && $user->update(['email_verified_at' => now()]));
    }
}
