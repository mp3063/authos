<?php

namespace App\Services;

use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\SecurityIncident;
use App\Models\User;
use App\Repositories\Contracts\OrganizationRepositoryInterface;
use App\Services\Contracts\OrganizationAnalyticsServiceInterface;
use Carbon\Carbon;
use Illuminate\Support\Collection;

class OrganizationAnalyticsService extends BaseService implements OrganizationAnalyticsServiceInterface
{
    protected OrganizationRepositoryInterface $organizationRepository;

    public function __construct(OrganizationRepositoryInterface $organizationRepository)
    {
        $this->organizationRepository = $organizationRepository;
    }

    /**
     * Get comprehensive analytics for an organization
     */
    public function getAnalytics(Organization $organization, string $period = '30d'): array
    {
        // Get date range based on period
        $dateRange = $this->getDateRangeForPeriod($period);

        // Get users in the organization (using direct organization_id)
        $userIds = User::where('organization_id', $organization->id)->pluck('id');

        // Get authentication logs for users in this organization
        $authLogs = AuthenticationLog::whereIn('user_id', $userIds)
            ->whereBetween('created_at', [$dateRange['start'], $dateRange['end']]);

        $successfulLogins = $authLogs->clone()->whereIn('event', AuthenticationLog::SUCCESSFUL_SIGN_INS)->count();
        $failedLogins = $authLogs->clone()->whereIn('event', AuthenticationLog::FAILED_SIGN_INS)->count();
        $totalLogins = $successfulLogins + $failedLogins;

        $uniqueUsersLoggedIn = $authLogs->clone()
            ->whereIn('event', AuthenticationLog::SUCCESSFUL_SIGN_INS)
            ->distinct('user_id')
            ->count('user_id');

        return [
            'total_logins' => $totalLogins,
            'successful_logins' => $successfulLogins,
            'failed_logins' => $failedLogins,
            'unique_users_logged_in' => $uniqueUsersLoggedIn,
            'login_trends' => $this->getLoginTrends($organization, $dateRange),
        ];
    }

    /**
     * Get comprehensive user metrics for an organization
     */
    public function getComprehensiveUserMetrics(Organization $organization, string $period = '30d'): array
    {
        $dateRange = $this->calculateDateRange($period, 'UTC');

        // Get all users in the organization (using direct relationship via organization_id)
        $totalUsers = User::where('organization_id', $organization->id)->count();
        $verifiedUsers = User::where('organization_id', $organization->id)
            ->whereNotNull('email_verified_at')
            ->count();
        $unverifiedUsers = User::where('organization_id', $organization->id)
            ->whereNull('email_verified_at')
            ->count();
        $mfaEnabledUsers = User::where('organization_id', $organization->id)
            ->whereNotNull('two_factor_secret')
            ->count();
        $mfaDisabledUsers = $totalUsers - $mfaEnabledUsers;

        // Calculate MFA adoption rate
        $mfaAdoptionRate = $totalUsers > 0 ? round(($mfaEnabledUsers / $totalUsers) * 100, 2) : 0;

        // Get users created this month
        $usersCreatedThisMonth = User::where('organization_id', $organization->id)
            ->whereBetween('created_at', [now()->startOfMonth(), now()->endOfMonth()])
            ->count();

        // Get active users (logged in within the period)
        $activeUsers = User::where('organization_id', $organization->id)
            ->whereHas('authenticationLogs', function ($query) use ($dateRange) {
                $query->whereIn('event', AuthenticationLog::SUCCESSFUL_SIGN_INS)
                    ->whereBetween('created_at', [$dateRange['start'], $dateRange['end']]);
            })
            ->count();

        return [
            'total_users' => $totalUsers,
            'active_users' => $activeUsers,
            'verified_users' => $verifiedUsers,
            'unverified_users' => $unverifiedUsers,
            'mfa_enabled_users' => $mfaEnabledUsers,
            'mfa_disabled_users' => $mfaDisabledUsers,
            'mfa_adoption_rate' => $mfaAdoptionRate,
            'users_created_this_month' => $usersCreatedThisMonth,
        ];
    }

    /**
     * Get application usage metrics for an organization
     */
    public function getApplicationUsage(Organization $organization, array $dateRange): Collection
    {
        return $organization->applications()
            ->with([
                'users' => function ($query) use ($dateRange) {
                    $query->withPivot(['last_login_at', 'login_count'])
                        ->wherePivot('last_login_at', '>=', $dateRange['start']);
                },
            ])
            ->get()
            ->map(function ($app) {
                return [
                    'id' => $app->id,
                    'name' => $app->name,
                    'total_users' => $app->users->count(),
                    'active_users' => $app->users->count(),
                    'total_logins' => $app->users->sum('pivot.login_count'),
                ];
            });
    }

    /**
     * Get security metrics for an organization
     */
    public function getSecurityMetrics(Organization $organization, string $period = '30d'): array
    {
        $dateRange = $this->calculateDateRange($period, 'UTC');

        $incidents = SecurityIncident::query()
            ->forOrganization($organization->id)
            ->whereBetween('detected_at', [$dateRange['start'], $dateRange['end']])
            ->get();

        $totalIncidents = $incidents->count();

        // Group incidents by type
        $incidentsByType = $incidents->groupBy('type')->map->count()->toArray();

        // Group incidents by severity
        $incidentsBySeverity = $incidents->groupBy('severity')->map->count()->toArray();

        // Count resolved vs pending
        $resolvedIncidents = $incidents->where('status', 'resolved')->count();
        $pendingIncidents = $incidents->whereIn('status', ['open', 'investigating'])->count();

        return [
            'total_incidents' => $totalIncidents,
            'incidents_by_type' => $incidentsByType,
            'incidents_by_severity' => $incidentsBySeverity,
            'resolved_incidents' => $resolvedIncidents,
            'pending_incidents' => $pendingIncidents,
        ];
    }

    /**
     * Get organization users with metrics
     */
    public function getOrganizationUsers(Organization $organization, array $filters = []): Collection
    {
        $query = User::where('users.organization_id', $organization->id)->withLastLogin()->with([
            'applications' => function ($query) use ($organization) {
                $query->where('organization_id', $organization->id)
                    ->withPivot(['last_login_at', 'login_count', 'granted_at']);
            },
        ]);

        $this->applyUserFilters($query, $filters);

        return $query->get();
    }

    /**
     * Apply filters to user query
     */
    private function applyUserFilters($query, array $filters): void
    {
        if (! empty($filters['search'])) {
            $search = $filters['search'];
            $query->where(function ($subQuery) use ($search) {
                $subQuery->where('name', 'LIKE', "%$search%")
                    ->orWhereLike('email', "%$search%");
            });
        }

        if (! empty($filters['role'])) {
            $query->whereHas('roles', function ($subQuery) use ($filters) {
                $subQuery->where('name', $filters['role']);
            });
        }

        if (isset($filters['is_active'])) {
            $query->where('is_active', $filters['is_active']);
        }

        if (! empty($filters['date_from'])) {
            $query->where('users.created_at', '>=', Carbon::parse($filters['date_from'])->startOfDay());
        }

        if (! empty($filters['date_to'])) {
            $query->where('users.created_at', '<=', Carbon::parse($filters['date_to'])->endOfDay());
        }
    }

    /**
     * Calculate date range based on period
     */
    private function calculateDateRange(string $period, string $timezone): array
    {
        $endDate = now($timezone);
        $startDate = match ($period) {
            '24h' => $endDate->copy()->subHours(24),
            '7d' => $endDate->copy()->subDays(7),
            '90d' => $endDate->copy()->subDays(90),
            default => $endDate->copy()->subDays(30), // Covers '30d' and any other periods
        };

        return [
            'start' => $startDate,
            'end' => $endDate,
        ];
    }

    public function getApplicationUsageMetrics(Organization $organization, string $startDate, string $endDate): array
    {
        $dateRange = [
            'start' => Carbon::parse($startDate),
            'end' => Carbon::parse($endDate),
        ];

        $usageMetrics = $this->getApplicationUsage($organization, $dateRange);

        return [
            'applications' => $usageMetrics,
            'total_applications' => $usageMetrics->count(),
            'most_active_application' => $usageMetrics->sortByDesc('total_logins')->first(),
        ];
    }

    public function getTopApplications(Organization $organization, int $limit = 10): array
    {
        $dateRange = $this->calculateDateRange('30d', 'UTC');
        $applications = $this->getApplicationUsage($organization, $dateRange)
            ->sortByDesc('total_logins')
            ->take($limit)
            ->values();

        return [
            'applications' => $applications,
            'total_count' => $applications->count(),
        ];
    }

    /**
     * Get filtered organizations with pagination
     */
    public function getFilteredOrganizations(?string $search = null, array $filters = [], string $sort = 'created_at', string $order = 'desc', int $perPage = 15, ?array $organizationIds = null)
    {
        return $this->organizationRepository->getFilteredOrganizations($search, $filters, $sort, $order, $perPage, $organizationIds);
    }

    /**
     * Get date range for a given period
     */
    private function getDateRangeForPeriod(string $period): array
    {
        $end = Carbon::now();

        $start = match ($period) {
            '24h' => $end->copy()->subHours(24),
            '7d' => $end->copy()->subDays(7),
            '30d' => $end->copy()->subDays(30),
            '90d' => $end->copy()->subDays(90),
            '1y' => $end->copy()->subYear(),
            default => $end->copy()->subDays(30),
        };

        return [
            'start' => $start,
            'end' => $end,
        ];
    }

    /**
     * Get login trends over the period
     */
    private function getLoginTrends(Organization $organization, array $dateRange): array
    {
        // Get users in the organization (using direct organization_id)
        $userIds = User::where('organization_id', $organization->id)->pluck('id');

        $trends = AuthenticationLog::whereIn('user_id', $userIds)
            ->whereBetween('created_at', [$dateRange['start'], $dateRange['end']])
            ->whereIn('event', AuthenticationLog::SUCCESSFUL_SIGN_INS)
            ->selectRaw('DATE(created_at) as date, COUNT(*) as count')
            ->groupBy('date')
            ->orderBy('date')
            ->get()
            ->map(function ($item) {
                return [
                    'date' => $item->date,
                    'count' => $item->count,
                ];
            })
            ->toArray();

        return $trends;
    }

    /**
     * Get application metrics for a specific organization
     */
    public function getApplicationMetrics(int $organizationId, string $period = '30d', ?int $applicationId = null): array
    {
        $organization = Organization::findOrFail($organizationId);
        $dateRange = $this->getDateRangeForPeriod($period);

        if ($applicationId) {
            // Get metrics for specific application
            $application = $organization->applications()->findOrFail($applicationId);

            return $this->getSpecificApplicationMetrics($application, $dateRange);
        }

        // Get metrics for all applications in the organization
        $applications = $this->getApplicationUsage($organization, $dateRange);

        // Count active applications (those with at least one user login in the period)
        $activeApplications = $applications->filter(function ($app) {
            return $app['active_users'] > 0;
        })->count();

        return [
            'total_applications' => $applications->count(),
            'active_applications' => $activeApplications,
            'applications' => $applications->toArray(),
        ];
    }

    /**
     * Get metrics for a specific application
     */
    private function getSpecificApplicationMetrics($application, array $dateRange): array
    {
        $usersCount = $application->users()->count();
        $activeUsersCount = $application->users()
            ->wherePivot('last_login_at', '>=', $dateRange['start'])
            ->count();

        return [
            'id' => $application->id,
            'name' => $application->name,
            'client_id' => $application->client_id,
            'total_users' => $usersCount,
            'active_users' => $activeUsersCount,
            'total_logins' => (int) $application->users()->sum('user_applications.login_count'),
            'created_at' => $application->created_at,
            'updated_at' => $application->updated_at,
        ];
    }
}
