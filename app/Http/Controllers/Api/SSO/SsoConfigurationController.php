<?php

namespace App\Http\Controllers\Api\SSO;

use App\Http\Controllers\Api\Traits\FindsOrgScopedSsoConfigurations;
use App\Http\Controllers\Controller;
use App\Models\Organization;
use App\Models\SSOConfiguration;
use App\Rules\RedirectHost;
use Exception;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

class SsoConfigurationController extends Controller
{
    use FindsOrgScopedSsoConfigurations;

    /**
     * Get SSO configuration for an organization
     */
    public function getSSOConfiguration(Request $request, int $organizationId): JsonResponse
    {
        $this->authorize('viewAny', SSOConfiguration::class);
        $organization = Organization::find($organizationId);
        $this->authorize('view', $organization ?? (new Organization)->forceFill(['id' => $organizationId]));
        abort_if($organization === null, 404);

        try {

            // Get active SSO configuration for the organization
            $ssoConfig = SSOConfiguration::whereHas('application', function ($query) use ($organizationId) {
                $query->where('organization_id', $organizationId);
            })
                ->where('is_active', true)
                ->first();

            if (! $ssoConfig) {
                return response()->json([
                    'message' => 'No active SSO configuration found for this organization',
                ], 404);
            }

            return response()->json([
                'id' => $ssoConfig->id,
                'name' => $ssoConfig->name ?? 'Default SSO Configuration',
                'provider' => $ssoConfig->provider,
                'application_id' => $ssoConfig->application_id,
                'logout_url' => $ssoConfig->logout_url,
                'callback_url' => $ssoConfig->callback_url,
                'allowed_domains' => $ssoConfig->allowed_domains,
                'session_lifetime' => $ssoConfig->session_lifetime,
                'settings' => $ssoConfig->settings,
                'configuration' => $ssoConfig->configuration,
                'is_active' => $ssoConfig->is_active,
                'created_at' => $ssoConfig->created_at,
                'updated_at' => $ssoConfig->updated_at,
            ]);

        } catch (Exception $e) {
            report($e);

            return response()->json([
                'message' => 'SSO configuration could not be processed',
            ], 404);
        }
    }

    /**
     * Create SSO configuration
     */
    public function createSSOConfiguration(Request $request): JsonResponse
    {
        $this->authorize('create', SSOConfiguration::class);

        $user = $request->user();

        $validated = $request->validate([
            'application_id' => [
                'required',
                'integer',
                Rule::exists('applications', 'id')->when(
                    ! $user->isSuperAdmin(),
                    fn ($rule) => $rule->where('organization_id', $user->organization_id)
                ),
            ],
            'logout_url' => 'required|url',
            'callback_url' => 'required|url',
            'allowed_domains' => 'sometimes|array',
            'allowed_domains.*' => ['required', new RedirectHost],
            'session_lifetime' => 'sometimes|integer|min:300',
            'settings' => 'sometimes|array',
        ]);

        try {
            $ssoConfig = SSOConfiguration::create(['allowed_domains' => [], ...$validated]);

            return response()->json([
                'id' => $ssoConfig->id,
                'application_id' => $ssoConfig->application_id,
                'logout_url' => $ssoConfig->logout_url,
                'callback_url' => $ssoConfig->callback_url,
                'allowed_domains' => $ssoConfig->allowed_domains,
                'session_lifetime' => $ssoConfig->session_lifetime,
                'settings' => $ssoConfig->settings,
                'is_active' => $ssoConfig->is_active,
                'created_at' => $ssoConfig->created_at,
                'updated_at' => $ssoConfig->updated_at,
            ], 201);

        } catch (Exception $e) {
            report($e);

            return response()->json([
                'message' => 'SSO configuration could not be created',
            ], 400);
        }
    }

    /**
     * Update SSO configuration
     */
    public function updateSSOConfiguration(Request $request, int $id): JsonResponse
    {
        $ssoConfig = $this->findOrgScopedSsoConfiguration($request->user(), $id, 'update');

        $validated = $request->validate([
            'logout_url' => 'sometimes|url',
            'callback_url' => 'sometimes|url',
            'allowed_domains' => 'sometimes|array',
            'allowed_domains.*' => ['required', new RedirectHost],
            'session_lifetime' => 'sometimes|integer|min:300',
            'settings' => 'sometimes|array',
            'is_active' => 'sometimes|boolean',
        ]);

        try {
            $ssoConfig->update($validated);

            return response()->json([
                'id' => $ssoConfig->id,
                'application_id' => $ssoConfig->application_id,
                'logout_url' => $ssoConfig->logout_url,
                'callback_url' => $ssoConfig->callback_url,
                'allowed_domains' => $ssoConfig->allowed_domains,
                'session_lifetime' => $ssoConfig->session_lifetime,
                'settings' => $ssoConfig->settings,
                'is_active' => $ssoConfig->is_active,
                'created_at' => $ssoConfig->created_at,
                'updated_at' => $ssoConfig->updated_at,
            ]);

        } catch (Exception $e) {
            report($e);

            return response()->json([
                'message' => 'SSO configuration could not be processed',
            ], 404);
        }
    }

    /**
     * Delete SSO configuration
     */
    public function deleteSSOConfiguration(Request $request, int $id): JsonResponse
    {
        $ssoConfig = $this->findOrgScopedSsoConfiguration($request->user(), $id, 'delete');

        try {
            $ssoConfig->delete();

            return response()->json([
                'message' => 'SSO configuration deleted successfully',
            ]);

        } catch (Exception $e) {
            report($e);

            return response()->json([
                'message' => 'SSO configuration could not be processed',
            ], 404);
        }
    }
}
