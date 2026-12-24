<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Api\Traits\ApiControllerHelpers;
use App\Http\Controllers\Api\Traits\FindsOrgScopedApplications;
use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\User;
use App\Rules\AllowedOrigin;
use App\Rules\RedirectUri;
use App\Services\AuthenticationLogService;
use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Illuminate\Support\Facades\Gate;
use Illuminate\Validation\Rule;
use Laravel\Passport\Token;

class ApplicationController extends BaseController
{
    use ApiControllerHelpers;
    use FindsOrgScopedApplications;

    protected AuthenticationLogService $authLogService;

    public function __construct(AuthenticationLogService $authLogService)
    {
        $this->authLogService = $authLogService;
        $this->middleware('auth:api');
    }

    /**
     * Display a paginated listing of applications
     */
    public function index(Request $request): JsonResponse
    {
        $this->authorize('viewAny', Application::class);

        $request->validate([
            'page' => 'sometimes|integer|min:1',
            'per_page' => 'sometimes|integer|min:1|max:100',
            'search' => 'sometimes|string|max:255',
            'sort' => 'sometimes|string|in:name,created_at,updated_at',
            'order' => 'sometimes|string|in:asc,desc',
            'organization_id' => 'sometimes|integer|exists:organizations,id',
            'is_active' => 'sometimes|boolean',
        ]);

        $query = Application::query()->with(['organization']);

        // Enforce organization-based data isolation for non-super-admin users
        $currentUser = auth()->user();
        if (! $currentUser->isSuperAdmin()) {
            $query->where('organization_id', $currentUser->organization_id);
        }

        // Apply filters
        if ($request->has('search')) {
            $search = $request->search;
            $query->where(function ($searchQuery) use ($search) {
                $searchQuery->whereLike('name', "%$search%")
                    ->orWhereLike('client_id', "%$search%");
            });
        }

        if ($request->has('organization_id')) {
            // Only allow filtering by organization_id if user is super admin or it's their own organization
            if ($currentUser->isSuperAdmin() ||
                $request->organization_id == $currentUser->organization_id) {
                $query->where('organization_id', $request->organization_id);
            }
        }

        if ($request->has('is_active')) {
            $query->where('is_active', $request->is_active);
        }

        // Apply sorting
        $sort = $request->input('sort', 'created_at');
        $order = $request->input('order', 'desc');
        $query->orderBy($sort, $order)->orderBy('id', $order);

        // Paginate
        $perPage = $request->input('per_page', 15);
        $applications = $query->paginate($perPage);

        return response()->json([
            'data' => collect($applications->items())->map(function ($app) {
                return $this->formatApplicationResponse($app);
            }),
            'meta' => [
                'pagination' => [
                    'current_page' => $applications->currentPage(),
                    'per_page' => $applications->perPage(),
                    'total' => $applications->total(),
                    'total_pages' => $applications->lastPage(),
                ],
            ],
            'links' => [
                'self' => $applications->url($applications->currentPage()),
                'next' => $applications->nextPageUrl(),
                'prev' => $applications->previousPageUrl(),
            ],
        ]);
    }

    /**
     * Store a newly created application
     */
    public function store(Request $request): JsonResponse
    {
        $this->authorize('create', Application::class);

        $caller = $request->user();
        abort_if(! $caller->isSuperAdmin() && $caller->organization_id === null, 403);

        $maxUris = 'max:'.config('oauth.clients.max_redirect_uris');

        $request->validate([
            'organization_id' => $caller->isSuperAdmin()
                ? ['required', Rule::exists('organizations', 'id')->withoutTrashed()]
                : ['sometimes', Rule::in([$caller->organization_id])],
            'name' => 'required|string|max:255',
            'redirect_uris' => ['required', 'array', 'min:1', $maxUris],
            'redirect_uris.*' => ['required', new RedirectUri($request->input('settings.client_type') === 'public')],
            'post_logout_redirect_uris' => ['sometimes', 'array', $maxUris],
            'post_logout_redirect_uris.*' => ['required', new RedirectUri($request->input('settings.client_type') === 'public')],
            'allowed_origins' => 'sometimes|array|max:10',
            'allowed_origins.*' => [new AllowedOrigin],
            'allowed_grant_types' => ['required', 'array', 'min:1', $this->publicClientGrantRule($request->input('settings.client_type') === 'public')],
            'allowed_grant_types.*' => 'in:authorization_code,client_credentials,refresh_token,password',
            'scopes' => 'sometimes|array',
            'scopes.*' => 'in:openid,profile,email,read,write,admin',
            'settings' => 'sometimes|array',
            'settings.token_lifetime' => 'sometimes|integer|min:300|max:86400', // 5 minutes to 24 hours
            'settings.refresh_token_lifetime' => 'sometimes|integer|min:3600|max:31536000', // 1 hour to 1 year
            'settings.require_pkce' => 'sometimes|boolean',
            'settings.auto_approve' => 'sometimes|boolean',
            'settings.client_type' => 'sometimes|in:confidential,public',
            'description' => 'sometimes|string|max:1000',
        ]);

        // Create application record with description stored in settings
        $settings = array_merge([
            'token_lifetime' => 3600,
            'refresh_token_lifetime' => 2592000,
            'require_pkce' => true,
            'auto_approve' => false,
        ], $request->input('settings', []));

        // Add description to settings if provided
        if ($request->has('description')) {
            $settings['description'] = $request->input('description');
        }

        $application = Application::create([
            'organization_id' => $caller->isSuperAdmin() ? $request->organization_id : $caller->organization_id,
            'name' => $request->name,
            'redirect_uris' => $request->redirect_uris,
            'post_logout_redirect_uris' => $request->input('post_logout_redirect_uris', []),
            'allowed_origins' => $request->input('allowed_origins', []),
            'allowed_grant_types' => $request->allowed_grant_types,
            'scopes' => $request->input('scopes', ['openid', 'profile', 'email']),
            'settings' => $settings,
            'is_active' => true,
        ]);

        return response()->json([
            'data' => [...$this->formatApplicationResponse($application, true), 'client_secret' => $application->plainSecret],
            'message' => 'Application created successfully',
        ], 201);
    }

    /**
     * Display the specified application
     */
    public function show(string $id): JsonResponse
    {
        $application = $this->findApplicationWithOrgScope($id)->load(Gate::allows('viewAny', User::class) ? ['organization', 'users'] : ['organization']);

        return $this->successResponse($this->formatApplicationResponse($application, true));
    }

    /**
     * Update the specified application
     */
    public function update(Request $request, string $id): JsonResponse
    {
        $application = $this->findApplicationWithOrgScope($id, 'update');

        $maxUris = 'max:'.config('oauth.clients.max_redirect_uris');

        $request->validate([
            'name' => 'sometimes|string|max:255',
            'description' => 'sometimes|string|max:1000',
            'redirect_uris' => ['sometimes', 'array', 'min:1', $maxUris],
            'redirect_uris.*' => ['required', new RedirectUri($application->isPublicClient())],
            'post_logout_redirect_uris' => ['sometimes', 'array', $maxUris],
            'post_logout_redirect_uris.*' => ['required', new RedirectUri($application->isPublicClient())],
            'allowed_origins' => 'sometimes|array|max:10',
            'allowed_origins.*' => [new AllowedOrigin],
            'allowed_grant_types' => ['sometimes', 'array', 'min:1', $this->publicClientGrantRule($application->isPublicClient())],
            'allowed_grant_types.*' => 'in:authorization_code,client_credentials,refresh_token,password',
            'scopes' => 'sometimes|array',
            'scopes.*' => 'in:openid,profile,email,read,write,admin',
            'settings' => 'sometimes|array',
            'settings.token_lifetime' => 'sometimes|integer|min:300|max:86400',
            'settings.refresh_token_lifetime' => 'sometimes|integer|min:3600|max:31536000',
            'settings.require_pkce' => 'sometimes|boolean',
            'settings.auto_approve' => 'sometimes|boolean',
            'settings.client_type' => ['sometimes', Rule::in([$application->isPublicClient() ? 'public' : 'confidential'])],
            'is_active' => 'sometimes|boolean',
        ]);

        $updateData = $request->only([
            'name', 'redirect_uris', 'post_logout_redirect_uris', 'allowed_origins',
            'allowed_grant_types', 'scopes', 'is_active',
        ]);

        if ($request->has('settings') || $request->has('description')) {
            $settings = array_merge($application->settings ?? [], $request->input('settings', []));

            // Add description to settings if provided
            if ($request->has('description')) {
                $settings['description'] = $request->input('description');
            }

            $updateData['settings'] = $settings;
        }

        $application->update($updateData);

        return response()->json([
            'data' => $this->formatApplicationResponse($application->fresh()),
            'message' => 'Application updated successfully',
        ]);
    }

    /**
     * Remove the specified application
     */
    public function destroy(string $id): JsonResponse
    {
        $application = $this->findApplicationWithOrgScope($id, 'delete');

        $application->delete();

        return response()->json([], 204);
    }

    /**
     * Regenerate application credentials
     */
    public function regenerateCredentials(string $id): JsonResponse
    {
        $application = $this->findApplicationWithOrgScope($id, 'update');

        if ($application->isPublicClient()) {
            return $this->validationErrorResponse(['client_type' => ['Public clients have no secret to regenerate.']]);
        }

        $application->regenerateSecret();

        return response()->json([
            'data' => [
                'client_id' => $application->client_id,
                'client_secret' => $application->plainSecret,
            ],
            'message' => 'Application credentials regenerated successfully',
        ]);
    }

    /**
     * Get application analytics
     */
    public function analytics(Request $request, string $id): JsonResponse
    {
        $application = $this->findApplicationWithOrgScope($id);

        $request->validate([
            'period' => 'sometimes|string|in:24h,7d,30d,90d',
        ]);

        $period = $request->input('period', '7d');

        // Calculate period start date
        $periodMap = [
            '24h' => now()->subHours(24),
            '7d' => now()->subDays(7),
            '30d' => now()->subDays(30),
            '90d' => now()->subDays(90),
        ];

        $startDate = $periodMap[$period];

        // Get analytics data
        $totalUsers = $application->users()->count();
        $activeTokens = Token::where('client_id', $application->passport_client_id)
            ->where('expires_at', '>', now())
            ->count();

        $baseQuery = AuthenticationLog::where('application_id', $application->id)
            ->where('created_at', '>=', $startDate);

        $successfulLogins = (clone $baseQuery)->whereIn('event', AuthenticationLog::SUCCESSFUL_SIGN_INS)->count();
        $failedLogins = (clone $baseQuery)->whereIn('event', AuthenticationLog::FAILED_SIGN_INS)->count();
        $uniqueUsers = (clone $baseQuery)->whereNotIn('event', AuthenticationLog::FAILED_SIGN_INS)->distinct('user_id')->count('user_id');

        return response()->json([
            'data' => [
                'period' => $period,
                'total_users' => $totalUsers,
                'active_tokens' => $activeTokens,
                'successful_logins' => $successfulLogins,
                'failed_logins' => $failedLogins,
                'unique_active_users' => $uniqueUsers,
                'login_success_rate' => $successfulLogins + $failedLogins > 0
                    ? round(($successfulLogins / ($successfulLogins + $failedLogins)) * 100, 2)
                    : 0,
            ],
        ]);
    }

    /**
     * Format application response
     */
    private function publicClientGrantRule(bool $isPublicClient): Closure
    {
        return function (string $attribute, mixed $value, Closure $fail) use ($isPublicClient): void {
            if ($isPublicClient && array_intersect((array) $value, Application::CONFIDENTIAL_ONLY_GRANTS) !== []) {
                $fail('A public client cannot use the password or client_credentials grant.');
            }
        };
    }

    private function formatApplicationResponse(Application $application, bool $detailed = false): array
    {
        $data = [
            'id' => $application->id,
            'name' => $application->name,
            'description' => $application->settings['description'] ?? null,
            'client_id' => $application->client_id,
            'redirect_uris' => $application->redirect_uris,
            'post_logout_redirect_uris' => $application->post_logout_redirect_uris ?? [],
            'allowed_origins' => $application->allowed_origins,
            'allowed_grant_types' => $application->allowed_grant_types,
            'scopes' => $application->scopes,
            'settings' => $application->settings,
            'is_active' => $application->is_active,
            'organization_id' => $application->organization_id,
            'organization' => $application->organization ? [
                'id' => $application->organization->id,
                'name' => $application->organization->name,
                'slug' => $application->organization->slug,
            ] : null,
            'user_count' => $application->users()->count(),
            'created_at' => $application->created_at,
            'updated_at' => $application->updated_at,
        ];

        if ($detailed) {
            if ($application->relationLoaded('users')) {
                $data['users'] = $application->users->map(function ($user) {
                    return [
                        'id' => $user->id,
                        'name' => $user->name,
                        'email' => $user->email,
                        'granted_at' => $user->pivot->granted_at ?? null,
                        'last_login_at' => $user->pivot->last_login_at ?? null,
                        'login_count' => $user->pivot->login_count ?? 0,
                    ];
                });
            }
        }

        return $data;
    }
}
