<?php

namespace App\Filament\Pages\Auth;

use App\Rules\MemberPassword;
use Filament\Auth\Pages\EditProfile as BaseEditProfile;
use Filament\Forms\Components\TextInput;
use Filament\Schemas\Components\Component;

class EditProfile extends BaseEditProfile
{
    protected function getPasswordFormComponent(): Component
    {
        /** @var TextInput $password */
        $password = parent::getPasswordFormComponent();

        return $password->rules(fn (): array => MemberPassword::lengthRules(auth()->user()));
    }
}
