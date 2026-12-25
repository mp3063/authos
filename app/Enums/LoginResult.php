<?php

namespace App\Enums;

enum LoginResult: string
{
    case Blocked = 'blocked';
    case InvalidCredentials = 'invalid_credentials';
    case Inactive = 'inactive';
    case EmailConfirmationRequired = 'email_confirmation_required';
    case MfaSetupRequired = 'mfa_setup_required';
    case MfaRequired = 'mfa_required';
    case Success = 'success';
}
