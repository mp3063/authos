<?php

namespace App\Filament\Pages\Auth;

use App\Models\User;
use App\Rules\MemberPassword;
use Filament\Auth\Pages\PasswordReset\ResetPassword as BaseResetPassword;
use Filament\Forms\Components\TextInput;
use Filament\Schemas\Components\Component;

class ResetPassword extends BaseResetPassword
{
    protected function getPasswordFormComponent(): Component
    {
        /** @var TextInput $password */
        $password = parent::getPasswordFormComponent();

        return $password->rules(fn (): array => MemberPassword::lengthRules(User::forEmail((string) $this->email)->first()));
    }
}
