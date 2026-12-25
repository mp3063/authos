<?php

namespace App\Filament\Pages\Auth;

use App\Services\CanonicalUrl;
use Filament\Auth\Pages\PasswordReset\RequestPasswordReset as BaseRequestPasswordReset;

class RequestPasswordReset extends BaseRequestPasswordReset
{
    public function request(): void
    {
        CanonicalUrl::make(fn () => parent::request());
    }
}
