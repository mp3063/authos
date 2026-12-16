<?php

namespace App\Services\Auth;

use App\Models\User;

final readonly class SocialResolution
{
    public function __construct(
        public ?User $user,
        public bool $linked,
        public bool $mayLinkByEmail,
        public bool $emailTaken,
    ) {}

    public function refusesEmailMatch(): bool
    {
        return $this->emailTaken && ! $this->mayLinkByEmail;
    }
}
