<?php

namespace App\Http\Controllers\Api\Bulk;

use App\Http\Controllers\Api\Traits\ApiControllerHelpers;
use App\Models\Organization;
use App\Models\User;
use App\Models\UserApplication;
use App\Services\AuthenticationLogService;
use App\Services\BulkOperationService;
use App\Services\UserRoleService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Spatie\Permission\Models\Role;

class BulkAccessController extends BaseController
{
    use ApiControllerHelpers;

    protected BulkOperationService $bulkOperationService;

    public function __construct(BulkOperationService $bulkOperationService, protected UserRoleService $roleService, private readonly AuthenticationLogService $authenticationLogs)
    {
        $this->bulkOperationService = $bulkOperationService;
        $this->middleware('auth:api');
    }

    /**
     * Bulk revoke user access to applications
     */
    public function bulkRevokeAccess(Request $request, string $organizationId): JsonResponse
    {
        $organization = Organization::findOrFail($organizationId);

        abort_unless($request->user()->can('view', $organization), 404);
        $this->authorize('create', UserApplication::class);

        // If 'reason' is provided but no application specified, revoke all roles instead of app access
        $revokeAllRoles = ! $request->has('application_id') && ! $request->has('application_ids') && $request->has('reason');

        abort_if($revokeAllRoles && ! $request->user()->hasOrganizationPermission('roles.assign'), 403);

        $request->validate([
            'user_ids' => 'required|array|min:1|max:100',
            'user_ids.*' => 'required|integer',
            'application_id' => ['required_without_all:application_ids,reason', 'integer', Rule::exists('applications', 'id')->where('organization_id', $organization->id)],
            'application_ids' => 'sometimes|array|min:1',
            'application_ids.*' => ['integer', Rule::exists('applications', 'id')->where('organization_id', $organization->id)],
            'reason' => 'sometimes|string|max:500',
        ]);

        $requestedIds = array_values(array_unique($request->input('user_ids')));
        $userIds = User::whereIn('id', $requestedIds)
            ->where('organization_id', $organization->id)
            ->pluck('id')
            ->all();
        $unknownIds = array_diff($requestedIds, $userIds);
        $applicationIds = array_values(array_unique(array_filter([$request->input('application_id'), ...$request->input('application_ids', [])])));

        try {
            if ($revokeAllRoles) {
                $caller = $request->user();
                $revoked = [];
                $failed = [];

                foreach (User::whereIn('id', $userIds)->get() as $user) {
                    $denial = $this->revokeOrganizationRoles($caller, $user, $organization, $request->input('reason'));

                    if ($denial === null) {
                        $revoked[] = ['user_id' => $user->id, 'name' => $user->name];
                    } else {
                        $failed[] = ['user_id' => $user->id, 'error' => $denial];
                    }
                }

                foreach ($unknownIds as $unknownId) {
                    $failed[] = ['user_id' => $unknownId, 'error' => 'User not found or not in organization'];
                }

                $total = count($requestedIds);

                return $this->successResponse([
                    'revoked_count' => count($revoked),
                    'successful' => $revoked,
                    'failed' => $failed,
                    'summary' => [
                        'total_revocations' => $total,
                        'successful' => count($revoked),
                        'failed' => $total - count($revoked),
                        'success_rate' => $total > 0 ? round((count($revoked) / $total) * 100, 2) : 0,
                    ],
                ], 'Bulk access revocation completed');
            }

            $result = $this->bulkOperationService->bulkRevokeAccess(
                $userIds,
                $applicationIds,
                $organization,
                $request->user(),
                $request->input('reason')
            );

            // The service returns the result directly, not wrapped in success/data structure
            $successful = $result['successful'] ?? [];
            $failed = $result['failed'] ?? [];

            foreach ($unknownIds as $unknownId) {
                $failed[] = ['user_id' => $unknownId, 'reason' => 'User not found or not in organization'];
            }

            $totalRevocations = count($requestedIds);
            $successfulCount = count($successful);
            $failedCount = count($failed);

            $message = sprintf(
                'Bulk access revocation completed: %d successful, %d failed',
                $successfulCount,
                $failedCount
            );

            return $this->successResponse([
                'revoked_count' => $successfulCount,
                'successful' => $successful,
                'failed' => $failed,
                'summary' => [
                    'total_revocations' => $totalRevocations,
                    'successful' => $successfulCount,
                    'failed' => $failedCount,
                    'success_rate' => $totalRevocations > 0 ? round(($successfulCount / $totalRevocations) * 100, 2) : 0,
                ],
            ], $message);
        } catch (\Exception $e) {
            report($e);

            return $this->serverErrorResponse('Failed to process bulk access revocations');
        }
    }

    private function revokeOrganizationRoles(User $caller, User $target, Organization $organization, string $reason): ?string
    {
        if ($caller->is($target)) {
            return 'You cannot change your own roles.';
        }

        if (! $caller->can('update', $target)) {
            return 'You are not allowed to change this user\'s roles.';
        }

        $organizationRoleIds = Role::query()->where('organization_id', $organization->id)->pluck('id');

        try {
            DB::transaction(function () use ($caller, $target, $organization, $organizationRoleIds, $reason): void {
                $held = $this->roleService->assignedRoleIds($target);
                $kept = $held->diff($organizationRoleIds)->values();
                $this->roleService->syncRolesAs($caller, $target, $kept);

                if ($kept->count() < $held->count()) {
                    $this->authenticationLogs->logAuthenticationEvent($target, 'bulk_role_assignment', [
                        'organization_id' => $organization->id,
                        'action' => 'revoke',
                        'reason' => $reason,
                        'performed_by' => $caller->id,
                    ]);
                }
            });
        } catch (ValidationException $e) {
            return $e->validator->errors()->first();
        } catch (\Exception $e) {
            report($e);

            return 'Failed to revoke the roles of this user';
        }

        return null;
    }
}
