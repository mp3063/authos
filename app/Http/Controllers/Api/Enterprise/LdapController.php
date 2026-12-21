<?php

namespace App\Http\Controllers\Api\Enterprise;

use App\Http\Controllers\Api\Traits\ApiControllerHelpers;
use App\Http\Requests\Enterprise\LdapConfigurationRequest;
use App\Models\LdapConfiguration;
use App\Services\LdapAuthService;
use Exception;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;

class LdapController extends BaseController
{
    use ApiControllerHelpers;

    public function __construct(
        private readonly LdapAuthService $ldapService
    ) {
        $this->middleware('auth:api');
    }

    public function testConnection(LdapConfigurationRequest $request): JsonResponse
    {
        $this->authorize('create', LdapConfiguration::class);

        try {
            $user = $this->getAuthenticatedUser();

            // Check if LDAP is enabled for the organization
            $ldapEnabled = $user->organization->settings['enterprise_features']['ldap_enabled'] ?? false;

            if (! $ldapEnabled) {
                return response()->json([
                    'success' => false,
                    'error' => 'feature_disabled',
                    'message' => 'LDAP feature is not enabled for this organization',
                ], 403);
            }

            $config = new LdapConfiguration($request->validated());
            $config->organization_id = $user->organization_id;

            $result = $this->ldapService->testConnection($config);

            return $this->successResponse([
                'connection_status' => $result['success'] ? 'success' : 'failed',
                'message' => $result['message'],
                'user_count' => $result['user_count'] ?? null,
            ], 'LDAP connection test completed');
        } catch (Exception $e) {
            report($e);

            return $this->errorResponse('LDAP connection test failed', 500);
        }
    }

    public function syncUsers(): JsonResponse
    {
        $config = $this->findActiveConfiguration('update');

        try {
            $stats = $this->ldapService->syncUsers($config, $config->organization);

            return $this->successResponse([
                'sync_results' => [
                    'created' => $stats['created'] ?? 0,
                    'updated' => $stats['updated'] ?? 0,
                    'skipped' => $stats['skipped'] ?? 0,
                    'failed' => $stats['failed'] ?? 0,
                ],
            ], 'LDAP user sync completed');
        } catch (Exception $e) {
            report($e);

            return $this->errorResponse('LDAP user sync failed', 500);
        }
    }

    public function listUsers(Request $request): JsonResponse
    {
        $config = $this->findActiveConfiguration('update');

        try {
            $limit = $request->input('limit', 100);
            $users = $this->ldapService->getUsersFromLdap($config, $limit);

            return $this->successResponse($users, 'LDAP users retrieved successfully');
        } catch (Exception $e) {
            report($e);

            return $this->errorResponse('Failed to retrieve LDAP users', 500);
        }
    }

    public function configure(LdapConfigurationRequest $request): JsonResponse
    {
        $user = $this->getAuthenticatedUser();
        $existing = $user?->organization_id === null
            ? null
            : LdapConfiguration::where('organization_id', $user->organization_id)->first();

        if ($existing) {
            $this->authorize('update', $existing);
        } else {
            $this->authorize('create', LdapConfiguration::class);
        }

        try {
            $config = LdapConfiguration::updateOrCreate(
                ['organization_id' => $user->organization_id],
                array_merge($request->validated(), [
                    'name' => $request->validated('name') ?? $existing?->name ?? 'Default LDAP',
                    'organization_id' => $user->organization_id,
                    'is_active' => true,
                ])
            );

            // Update organization settings
            $settings = $user->organization->settings ?? [];
            $settings['ldap_config'] = [
                'host' => $config->host,
                'port' => $config->port,
                'base_dn' => $config->base_dn,
                'user_filter' => $config->user_filter,
                'username_attribute' => $config->user_attribute,
            ];
            $user->organization->update(['settings' => $settings]);

            return $this->successResponse([
                'ldap_config' => $config->makeHidden(['password']),
            ], 'LDAP configuration saved successfully');
        } catch (Exception $e) {
            report($e);

            return $this->errorResponse('Failed to save LDAP configuration', 500);
        }
    }

    private function findActiveConfiguration(string $ability): LdapConfiguration
    {
        $organizationId = $this->getAuthenticatedUser()->organization_id;

        $config = $organizationId === null ? null : LdapConfiguration::where('organization_id', $organizationId)
            ->where('is_active', true)
            ->first();

        $this->authorize($ability, $config ?? new LdapConfiguration(['organization_id' => $organizationId]));

        return $config ?? throw new ModelNotFoundException;
    }
}
