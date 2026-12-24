<?php

namespace App\Services\Auth;

use App\Models\Invitation;
use App\Models\Organization;
use App\Models\User;

final readonly class SignUpOffer
{
    private function __construct(
        public Organization $organization,
        public ?Invitation $invitation = null,
    ) {}

    public static function fromLink(?string $slug, ?string $invitationToken): ?self
    {
        return $invitationToken === null ? self::fromSlug($slug) : self::fromInvitation($invitationToken);
    }

    public static function fromSlug(?string $slug): ?self
    {
        $organization = filled($slug) ? Organization::where('slug', $slug)->first() : null;

        return $organization?->allowsRegistration() ? new self($organization) : null;
    }

    public static function fromInvitation(string $token): ?self
    {
        $invitation = Invitation::findByToken($token);

        $organization = $invitation?->isPending() && $invitation->hasActiveInviter() ? $invitation->organization : null;

        return $organization instanceof Organization && $organization->is_active ? new self($organization, $invitation) : null;
    }

    public function invitedAccount(): ?User
    {
        return $this->invitation === null ? null : User::withTrashed()->forEmail($this->invitation->email)->first();
    }

    public function isFor(User $user): bool
    {
        return ! $user->trashed() && $user->organization_id === $this->organization->id;
    }
}
