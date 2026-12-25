<?php

namespace App\Services\Auth;

use App\Models\User;
use App\Models\UserConsent;
use App\Services\Compliance\ConsentTrackingService;
use App\Services\DefaultRoleAssigner;
use App\Services\InvitationAcceptanceService;

class MemberSignUp
{
    public function __construct(
        private readonly ConsentTrackingService $consents,
        private readonly DefaultRoleAssigner $defaultRoles,
        private readonly InvitationAcceptanceService $invitations,
    ) {}

    /**
     * Make a second submission of the same invitation wait and then refuse it. Call it first in the transaction that creates the user.
     *
     * @throws SignUpRefused
     */
    public function begin(?SignUpOffer $offer): void
    {
        if ($offer?->invitation !== null) {
            $this->invitations->claim($offer->invitation);
        }
    }

    /**
     * Record the consent, give the role and note who has to confirm the email. Call it in the transaction that creates the user.
     *
     * @throws SignUpRefused
     */
    public function complete(User $user, ?SignUpOffer $offer): void
    {
        if ($user->organization_id !== null) {
            $this->consents->recordConsent($user, UserConsent::TYPE_TERMS, (string) config('compliance.terms_version', 'v1.0'));
        }

        if ($offer?->invitation === null || ! $this->invitations->acceptAsNewMember($offer->invitation, $user)) {
            $this->defaultRoles->assign($user);
        }

        if ($offer?->invitation === null && $user->email_verified_at === null) {
            $user->forceFill(['must_confirm_email' => true])->saveQuietly();
        }
    }
}
