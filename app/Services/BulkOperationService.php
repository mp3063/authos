<?php

namespace App\Services;

use App\Models\CustomRole;
use App\Models\Organization;
use App\Models\Role;
use App\Models\User;
use App\Models\UserApplication;
use App\Services\Contracts\BulkOperationServiceInterface;
use Exception;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use Spatie\Activitylog\Models\Activity;

class BulkOperationService extends BaseService implements BulkOperationServiceInterface
{
    public function __construct(
        protected BulkInvitationService $bulkInvitationService,
        protected UserRoleService $userRoleService
    ) {}

    /**
     * Bulk invite multiple users to an organization
     */
    public function bulkInviteUsers(array $invitations, Organization $organization, string $roleId, User $caller): array
    {
        return $this->bulkInvitationService->inviteUsers($invitations, $organization, $roleId, $caller);
    }

    /**
     * Bulk assign or revoke roles for multiple users (extended method)
     */
    public function bulkAssignOrRevokeRoles(
        array $userIds,
        array $roles,
        array $customRoleIds,
        string $action,
        Organization $organization,
        User $currentUser
    ): array {
        $users = User::whereIn('id', $userIds)->get();

        // Validate that all users belong to the organization
        $invalidUsers = $users->where('organization_id', '!=', $organization->id);
        if ($invalidUsers->count() > 0) {
            throw new InvalidArgumentException('One or more users do not belong to this organization.');
        }

        // Validate that custom roles belong to the organization
        if (! empty($customRoleIds)) {
            $customRoles = CustomRole::whereIn('id', $customRoleIds)
                ->where('organization_id', $organization->id)
                ->active()
                ->get();

            if ($customRoles->count() !== count($customRoleIds)) {
                throw new InvalidArgumentException('One or more custom roles do not belong to this organization.');
            }
        }

        $results = [
            'successful' => [],
            'failed' => [],
        ];

        $revocable = $action === 'assign' || $roles === [] ? new Collection : $this->userRoleService->manageableRoles($currentUser, $organization->id);

        return DB::transaction(function () use ($users, $roles, $customRoleIds, $action, $organization, $currentUser, $revocable, &$results) {
            foreach ($users as $user) {
                try {
                    if ($action === 'assign') {
                        $this->assignRolesToUser($user, $roles, $customRoleIds, $organization, $currentUser);
                    } elseif (! $this->revokeRolesFromUser($user, $roles, $customRoleIds, $revocable)) {
                        $results['failed'][] = $this->formatErrorResult($user, 'This user holds none of these roles, or you may not revoke them');

                        continue;
                    }

                    $results['successful'][] = $this->formatUserResult($user);
                } catch (Exception $e) {
                    report($e);

                    $results['failed'][] = $this->formatErrorResult($user, 'Failed to update roles for this user');
                }
            }

            return $results;
        });
    }

    /**
     * Bulk revoke access for multiple users
     *
     * @param  array<int, int|string>  $applicationIds
     */
    public function bulkRevokeAccess(array $userIds, array $applicationIds, Organization $organization, User $caller): array
    {
        return $this->bulkRevokeAccessExtended($userIds, ['application_ids' => $applicationIds], $organization, $caller);
    }

    /**
     * Bulk revoke access for multiple users (extended method)
     */
    public function bulkRevokeAccessExtended(
        array $userIds,
        array $options,
        Organization $organization,
        User $currentUser
    ): array {
        $users = User::whereIn('id', $userIds)->get();
        $applicationIds = $options['application_ids'] ?? [];
        $revokeAllAccess = $options['revoke_all_access'] ?? false;

        $results = [
            'successful' => [],
            'failed' => [],
        ];

        return DB::transaction(function () use ($users, $organization, $applicationIds, $revokeAllAccess, $currentUser, &$results, $options) {
            foreach ($users as $user) {
                try {
                    if ($revokeAllAccess) {
                        $this->revokeAllUserAccess($user, $organization);
                    } else {
                        $this->revokeSpecificUserAccess($user, $organization, $applicationIds);
                    }

                    $results['successful'][] = $this->formatUserResult($user);
                } catch (Exception $e) {
                    report($e);

                    $results['failed'][] = $this->formatErrorResult($user, 'Failed to revoke access for this user');
                }
            }

            // Log bulk revocation activity
            $this->logBulkRevocationActivity($organization, $currentUser, $results, $applicationIds, $revokeAllAccess, $options['reason'] ?? null);

            return $results;
        });
    }

    /**
     * Check if the user has permission to manage the organization
     */
    public function checkOrganizationPermission(User $user, Organization $organization): bool
    {
        return $user->isSuperAdmin() || $user->organization_id === $organization->id;
    }

    /**
     * Format user result for bulk operations
     */
    private function formatUserResult(User $user, ?string $operation = null): array
    {
        $result = [
            'user_id' => $user->id,
            'email' => $user->email,
            'name' => $user->name,
        ];

        if ($operation) {
            $result['operation'] = $operation;
        }

        return $result;
    }

    /**
     * Format error result for bulk operations
     */
    private function formatErrorResult(User $user, string $reason): array
    {
        return [
            'user_id' => $user->id,
            'email' => $user->email,
            'reason' => $reason,
        ];
    }

    /**
     * Assign roles to a user
     */
    private function assignRolesToUser(User $user, array $roles, array $customRoleIds, Organization $organization, User $currentUser): void
    {
        // Assign standard roles
        foreach ($roles as $role) {
            $this->userRoleService->assignRole($user, (string) $this->organizationRole($currentUser, $organization, $role)->id);
        }

        // Assign custom roles
        foreach ($customRoleIds as $customRoleId) {
            $user->customRoles()->syncWithoutDetaching([
                $customRoleId => [
                    'granted_at' => now(),
                    'granted_by' => $currentUser->id,
                ],
            ]);
        }
    }

    private function organizationRole(User $caller, Organization $organization, string $name): Role
    {
        return $this->userRoleService->findAssignableRole($caller, $organization->id, $name)
            ?? throw new InvalidArgumentException("Role '{$name}' does not exist for organization {$organization->id}");
    }

    /**
     * Revoke roles from a user; false when nothing was taken away
     *
     * @param  Collection<int, Role>  $revocable
     */
    private function revokeRolesFromUser(User $user, array $roles, array $customRoleIds, Collection $revocable): bool
    {
        $revoked = 0;

        foreach ($roles as $name) {
            $named = $this->rolesNamed($revocable, $name);

            if ($named->isEmpty()) {
                throw new InvalidArgumentException("There is no role '{$name}' to revoke");
            }

            foreach ($named as $role) {
                $revoked += (int) $this->userRoleService->removeRole($user, (string) $role->id);
            }
        }

        $revoked += $user->customRoles()->detach($customRoleIds);

        return $revoked > 0;
    }

    /**
     * Other spellings of the name count only when none matches exactly
     *
     * @param  Collection<int, Role>  $roles
     * @return Collection<int, Role>
     */
    private function rolesNamed(Collection $roles, string $name): Collection
    {
        $exact = $roles->whereStrict('name', $name);

        return $exact->isEmpty()
            ? $roles->filter(fn (Role $role): bool => mb_strtolower($role->name) === mb_strtolower($name))
            : $exact;
    }

    /**
     * Revoke all access for a user in an organization
     */
    private function revokeAllUserAccess(User $user, Organization $organization): void
    {
        // Remove all application access for this organization
        $orgApplications = $organization->applications()->pluck('id');
        $user->applications()->detach($orgApplications);
        UserApplication::revokeTokens($user->id, $orgApplications->all());

        // Remove all custom roles for this organization
        $customRoles = CustomRole::where('organization_id', $organization->id)->pluck('id');
        $user->customRoles()->detach($customRoles);

        // Remove standard roles for this organization
        $organizationRoleIds = Role::query()->where('organization_id', $organization->id)->pluck('id');
        $this->userRoleService->assignedRoleIds($user)->intersect($organizationRoleIds)
            ->each(fn (int $roleId) => $this->userRoleService->removeRole($user, (string) $roleId));
    }

    /**
     * Revoke specific application access for a user
     */
    private function revokeSpecificUserAccess(User $user, Organization $organization, array $applicationIds): void
    {
        if (! empty($applicationIds)) {
            // Validate applications belong to organization
            $validApplications = $organization->applications()->whereIn('id', $applicationIds)->pluck('id');
            $user->applications()->detach($validApplications);
            UserApplication::revokeTokens($user->id, $validApplications->all());
        }
    }

    /**
     * Log bulk revocation activity
     */
    private function logBulkRevocationActivity(
        Organization $organization,
        User $currentUser,
        array $results,
        array $applicationIds,
        bool $revokeAllAccess,
        ?string $reason
    ): void {
        Activity::create([
            'log_name' => 'default',
            'description' => 'Bulk application access revocation',
            'subject_type' => Organization::class,
            'subject_id' => $organization->id,
            'causer_type' => User::class,
            'causer_id' => $currentUser->id,
            'properties' => [
                'user_count' => count($results['successful']),
                'application_ids' => $applicationIds,
                'revoke_all_access' => $revokeAllAccess,
                'reason' => $reason,
            ],
        ]);
    }

    public function bulkUserOperations(array $userIds, string $operation, Organization $organization): array
    {
        $results = [
            'successful' => [],
            'failed' => [],
        ];

        $users = User::whereIn('id', $userIds)
            ->where('organization_id', $organization->id)
            ->get();

        return DB::transaction(function () use ($users, $operation, &$results) {
            foreach ($users as $user) {
                try {
                    switch ($operation) {
                        case 'activate':
                            $user->update(['is_active' => true]);
                            break;
                        case 'deactivate':
                            $user->update(['is_active' => false]);
                            break;
                        case 'delete':
                            $user->delete();
                            break;
                        default:
                            throw new InvalidArgumentException("Invalid operation: $operation");
                    }

                    $results['successful'][] = $this->formatUserResult($user, $operation);
                } catch (Exception $e) {
                    report($e);

                    $results['failed'][] = $this->formatErrorResult($user, 'Failed to apply the operation to this user');
                }
            }

            return $results;
        });
    }
}
