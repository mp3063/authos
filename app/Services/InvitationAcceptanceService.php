<?php

namespace App\Services;

use App\Mail\InvitationAccepted;
use App\Models\Invitation;
use App\Models\User;
use App\Services\Auth\SignUpRefused;
use Exception;
use Illuminate\Database\Eloquent\Collection as EloquentCollection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;

class InvitationAcceptanceService
{
    private const string ROLE_REFUSED_MESSAGE = 'The person who invited you can no longer grant this role. Ask for a new invitation.';

    public function __construct(protected UserRoleService $userRoles) {}

    /**
     * Accept an invitation for an existing authenticated user
     */
    public function acceptAsExistingUser(string $token, User $user): bool
    {
        $invitation = Invitation::where('token', $token)->first();

        if (! $invitation) {
            throw new SignUpRefused(SignUpRefused::INVITATION_INVALID, 'Invalid or expired invitation');
        }

        if (! $invitation->isPending()) {
            throw new SignUpRefused(SignUpRefused::INVITATION_INVALID, $invitation->isExpired() ? 'Invitation has expired' : 'Invitation already accepted');
        }

        // Verify the invitation email matches the user's email
        if ($invitation->email !== $user->email) {
            throw new SignUpRefused(SignUpRefused::INVITATION_EMAIL_MISMATCH, 'Invitation email does not match your account email');
        }

        if ($user->organization_id !== $invitation->organization_id) {
            throw new SignUpRefused(SignUpRefused::INVITATION_ORGANIZATION_MISMATCH, 'This invitation is for a different organization than your account');
        }

        return DB::transaction(function () use ($invitation, $user) {
            // Accept the invitation
            $invitation->accept($user);

            // Assign the role to the user if they don't already have it
            if ($invitation->role) {
                $this->assignInvitedRole($user, $invitation, $user->getDefaultGuardName());
            }

            $this->notifyInviter($invitation, $user);

            return true;
        });
    }

    /**
     * Accept an invitation for the user that is being created in the current transaction.
     *
     * @return bool whether the user got the invited role
     *
     * @throws SignUpRefused
     */
    public function acceptAsNewMember(Invitation $invitation, User $user): bool
    {
        $invitation = Invitation::whereKey($invitation->id)->lockForUpdate()->first();

        if (! $invitation?->isPending()) {
            throw new SignUpRefused(SignUpRefused::INVITATION_INVALID, 'This invitation has already been used or has expired.');
        }

        $hasInvitedRole = $this->assignInvitedRole($user, $invitation, 'api');
        $invitation->accept($user);
        DB::afterCommit(fn () => $this->notifyInviter($invitation, $user));

        return $hasInvitedRole;
    }

    /**
     * @throws SignUpRefused when the role carries permissions the inviter can no longer grant
     */
    private function assignInvitedRole(User $user, Invitation $invitation, string $guard): bool
    {

        $inviter = $invitation->inviter;

        if ($inviter instanceof User && $inviter->isDeactivated()) {
            throw new SignUpRefused(SignUpRefused::INVITATION_ROLE_REFUSED, self::ROLE_REFUSED_MESSAGE);
        }

        $role = $inviter
            ? $this->userRoles->findAssignableRole($inviter, $invitation->organization_id, $invitation->role, $guard)
            : null;

        if (! $role) {
            logger()->warning('Unable to assign role during invitation acceptance', [
                'role' => $invitation->role,
                'user_id' => $user->id,
            ]);

            return false;
        }

        if ($this->userRoles->roleChangeDenial($inviter, $user, new EloquentCollection([$role]))) {
            throw new SignUpRefused(SignUpRefused::INVITATION_ROLE_REFUSED, self::ROLE_REFUSED_MESSAGE);
        }

        $this->userRoles->assignRole($user, (string) $role->id);

        return true;
    }

    private function notifyInviter(Invitation $invitation, User $user): void
    {
        try {
            if ($invitation->inviter) {
                Mail::to($invitation->inviter->email)->send(
                    new InvitationAccepted($invitation, $user)
                );
            }
        } catch (Exception $e) {
            logger()->error('Failed to send invitation accepted email', [
                'invitation_id' => $invitation->id,
                'error' => $e->getMessage(),
            ]);
        }
    }

    public function decline(string $token, ?string $reason = null): bool
    {
        $invitation = Invitation::where('token', $token)->first();

        if (! $invitation) {
            throw new Exception('Invalid or expired invitation');
        }

        if (! $invitation->isPending()) {
            throw new Exception($invitation->isExpired() ? 'Invitation has expired' : 'Invitation already processed');
        }

        return DB::transaction(function () use ($invitation, $reason) {
            $invitation->status = 'declined';
            $invitation->declined_at = now();
            $invitation->decline_reason = $reason;
            $invitation->save();

            return true;
        });
    }
}
