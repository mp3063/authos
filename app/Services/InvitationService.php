<?php

namespace App\Services;

use App\Mail\OrganizationInvitation;
use App\Models\Invitation;
use App\Models\Organization;
use App\Models\User;
use Exception;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Support\Facades\Mail;
use Illuminate\Validation\ValidationException;

class InvitationService
{
    public function __construct(
        protected InvitationAuthorizer $authorizer,
        protected InvitationAcceptanceService $acceptance,
        protected UserRoleService $userRoles,
    ) {}

    public function sendInvitation(
        int $organizationId,
        string $email,
        $inviter, // Can be User instance or int
        string $role = 'user',
        array $metadata = [],
        bool $preventDuplicates = false,
        ?string $expiresAt = null,
    ): Invitation {
        $organization = Organization::findOrFail($organizationId);

        // Handle inviter - can be User instance or ID
        if ($inviter instanceof User) {
            $inviterUser = $inviter;
            $inviterId = $inviter->id;
        } else {
            $inviterId = $inviter;
            $inviterUser = User::with('roles')->findOrFail($inviterId);
        }

        // Validate that the inviter has permission to invite to this organization
        if (! $this->authorizer->canInviteToOrganization($inviterUser, $organization)) {
            throw new AuthorizationException('User does not have permission to invite users to this organization');
        }

        if (! $this->userRoles->canGrantRoleNamed($inviterUser, $organizationId, $role)) {
            throw ValidationException::withMessages(['role' => 'You cannot invite users with this role.']);
        }

        // Check if user is already a member of the organization
        if ($this->isUserInOrganization($email, $organizationId)) {
            throw ValidationException::withMessages([
                'email' => 'User is already a member of this organization',
            ]);
        }

        // Check for existing pending invitation
        $existingInvitation = Invitation::where('organization_id', $organizationId)
            ->forEmail($email)
            ->pending()
            ->first();

        if ($existingInvitation) {
            if ($preventDuplicates) {
                throw ValidationException::withMessages([
                    'email' => 'A pending invitation for this email already exists in this organization',
                ]);
            } else {
                // Delete existing pending invitation to replace it
                $existingInvitation->delete();
            }
        }

        // Create the invitation
        $invitation = Invitation::create([
            'organization_id' => $organizationId,
            'email' => $email,
            'role' => $role,
            'inviter_id' => $inviterId,
            'metadata' => $metadata,
            'expires_at' => $expiresAt,
        ]);

        // Send invitation email
        try {
            Mail::to($email)->send(new OrganizationInvitation($invitation));
        } catch (Exception $e) {
            // Log the error but don't fail the invitation creation
            logger()->error('Failed to send invitation email', [
                'invitation_id' => $invitation->id,
                'email' => $email,
                'error' => $e->getMessage(),
            ]);
        }

        return $invitation;
    }

    /**
     * Accept an invitation for an existing authenticated user
     */
    public function acceptInvitationAsExistingUser(string $token, User $user): bool
    {
        return $this->acceptance->acceptAsExistingUser($token, $user);
    }

    public function declineInvitation(string $token, ?string $reason = null): bool
    {
        return $this->acceptance->decline($token, $reason);
    }

    public function cancelInvitation(int $invitationId, User $canceller, ?int $organizationId = null): bool
    {
        $invitation = $this->findManageableInvitation(
            $invitationId,
            $canceller,
            $organizationId,
            'Not authorized to cancel this invitation'
        );

        return $invitation->markAsCancelled($canceller);
    }

    public function resendInvitation(int $invitationId, User $sender, ?int $organizationId = null): Invitation
    {
        $invitation = $this->findManageableInvitation(
            $invitationId,
            $sender,
            $organizationId,
            'User does not have permission to resend this invitation'
        );

        // An expired invitation keeps the status pending
        if ($invitation->status !== 'pending') {
            throw new Exception('Only a pending or expired invitation can be resent');
        }

        $this->ensureInviterCanGrantRole($invitation, $sender);

        $invitation->extend();
        $this->replaceLink($invitation);

        return $invitation;
    }

    /**
     * Take the old link away and mail a new one.
     */
    public function replaceLink(Invitation $invitation): void
    {
        $invitation->generateNewToken();

        try {
            Mail::to($invitation->email)->send(new OrganizationInvitation($invitation));
        } catch (Exception $e) {
            logger()->error('Failed to resend invitation email', [
                'invitation_id' => $invitation->id,
                'error' => $e->getMessage(),
            ]);
        }
    }

    /**
     * The invited role comes from the inviter, so the sender takes over from one who can no longer grant it.
     *
     * @throws ValidationException
     */
    private function ensureInviterCanGrantRole(Invitation $invitation, User $sender): void
    {
        $inviter = $invitation->inviter;

        if ($inviter instanceof User && $invitation->hasActiveInviter() && $this->userRoles->canGrantRoleNamed($inviter, $invitation->organization_id, $invitation->role)) {
            return;
        }

        if (! $this->userRoles->canGrantRoleNamed($sender, $invitation->organization_id, $invitation->role)) {
            throw ValidationException::withMessages(['role' => "Neither the person who sent this invitation nor you can grant the role \"{$invitation->role}\". Change the role first."]);
        }

        $invitation->update(['inviter_id' => $sender->id]);
        $invitation->setRelation('inviter', $sender);
    }

    public function bulkInvite(
        int $organizationId,
        array $invitations,
        $inviter // Can be User instance or int for backward compatibility
    ): array {
        // Add validation for maximum batch size
        if (count($invitations) > 100) {
            throw ValidationException::withMessages([
                'invitations' => 'Cannot invite more than 100 users at once',
            ]);
        }

        $successful = [];
        $failed = [];
        $organization = Organization::findOrFail($organizationId);

        // Handle inviter - can be User instance or ID for backward compatibility
        if ($inviter instanceof User) {
            $inviterUser = $inviter;
        } else {
            $inviterUser = User::with('roles')->findOrFail($inviter);
        }

        if (! $this->authorizer->canInviteToOrganization($inviterUser, $organization)) {
            throw new AuthorizationException('User does not have permission to invite users to this organization');
        }

        foreach ($invitations as $inviteData) {
            try {
                $invitation = $this->sendInvitation(
                    $organizationId,
                    $inviteData['email'],
                    $inviterUser, // Pass user instance
                    $inviteData['role'] ?? 'user',
                    $inviteData['metadata'] ?? [],
                    true // Prevent duplicates for API bulk operations
                );

                $successful[] = [
                    'email' => $inviteData['email'],
                    'status' => 'success',
                    'invitation_id' => $invitation->id,
                ];
            } catch (Exception $e) {
                $failed[] = [
                    'email' => $inviteData['email'],
                    'status' => 'error',
                    'error' => $e->getMessage(),
                ];
            }
        }

        return [
            'successful' => $successful,
            'failed' => $failed,
        ];
    }

    private function findManageableInvitation(int $invitationId, User $user, ?int $organizationId, string $deniedMessage): Invitation
    {
        $invitation = Invitation::query()
            ->when(! $user->isSuperAdmin(), fn ($query) => $query
                ->whereNotNull('organization_id')
                ->where('organization_id', $user->organization_id))
            ->when($organizationId !== null, fn ($query) => $query->where('organization_id', $organizationId))
            ->find($invitationId);

        $subject = $invitation ?? new Invitation(['organization_id' => $user->organization_id]);

        if (! $this->authorizer->canManageInvitation($user, $subject)) {
            throw new AuthorizationException($deniedMessage);
        }

        if (! $invitation) {
            throw new ModelNotFoundException('Invitation not found');
        }

        return $invitation;
    }

    public function getOrganizationInvitations(
        int $organizationId,
        User $user,
        string $status = 'all'
    ): mixed {
        $organization = Organization::find($organizationId);

        if (! $organization || ! $this->authorizer->canViewInvitations($user, $organization)) {
            throw new AuthorizationException('User does not have permission to view invitations for this organization');
        }

        $query = $organization->invitations()
            ->with(['inviter', 'acceptor', 'organization']);

        switch ($status) {
            case 'pending':
                $query->pending();
                break;
            case 'expired':
                $query->expired();
                break;
            case 'accepted':
                $query->accepted();
                break;
        }

        return $query->orderBy('created_at', 'desc')->orderBy('id', 'desc')->get();
    }

    public function getPendingInvitations(int $organizationId): mixed
    {
        return Invitation::where('organization_id', $organizationId)
            ->pending()
            ->with(['inviter', 'organization'])
            ->orderBy('created_at', 'desc')
            ->get();
    }

    private function isUserInOrganization(string $email, int $organizationId): bool
    {
        return User::forEmail($email)
            ->where('organization_id', $organizationId)
            ->exists();
    }

    public function cleanupExpiredInvitations(): int
    {
        return Invitation::expired()->delete() ?: 0;
    }
}
