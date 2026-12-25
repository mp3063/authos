<?php

namespace App\Services\Auth;

use Exception;

class SignUpRefused extends Exception
{
    public const string TERMS_REQUIRED = 'terms_required';

    public const string REGISTRATION_DISABLED = 'registration_disabled';

    public const string INVITATION_INVALID = 'invitation_invalid';

    public const string INVITATION_EMAIL_MISMATCH = 'invitation_email_mismatch';

    public const string INVITATION_EMAIL_UNCONFIRMED = 'invitation_email_unconfirmed';

    public const string EMAIL_UNCONFIRMED = 'email_unconfirmed';

    public const string INVITATION_ROLE_REFUSED = 'invitation_role_refused';

    public const string INVITATION_ORGANIZATION_MISMATCH = 'invitation_organization_mismatch';

    public function __construct(public readonly string $error, string $message)
    {
        parent::__construct($message);
    }
}
