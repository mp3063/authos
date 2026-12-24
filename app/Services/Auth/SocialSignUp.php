<?php

namespace App\Services\Auth;

final readonly class SocialSignUp
{
    public function __construct(
        public ?string $organizationSlug = null,
        public ?string $invitationToken = null,
        public bool $termsAccepted = false,
    ) {}

    /**
     * @param  array<string, mixed>  $state
     */
    public static function fromState(array $state): self
    {
        return new self($state['organization_slug'] ?? null, $state['invitation_token'] ?? null, $state['terms_accepted'] ?? false);
    }

    /**
     * What the new account may join; null when it asks for no organization.
     *
     * @throws SignUpRefused
     */
    public function offer(): ?SignUpOffer
    {
        if (! $this->termsAccepted) {
            throw new SignUpRefused(SignUpRefused::TERMS_REQUIRED, 'Accept the terms of service to create an account.');
        }

        if (blank($this->organizationSlug) && blank($this->invitationToken)) {
            return null;
        }

        return SignUpOffer::fromLink($this->organizationSlug, $this->invitationToken) ?? throw ($this->invitationToken === null
            ? new SignUpRefused(SignUpRefused::REGISTRATION_DISABLED, 'This organization does not allow new user registration.')
            : new SignUpRefused(SignUpRefused::INVITATION_INVALID, 'This invitation is not valid or has expired.'));
    }
}
