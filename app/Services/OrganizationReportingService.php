<?php

namespace App\Services;

use App\Models\AccountLockout;
use App\Models\AuthenticationLog;
use App\Models\CustomRole;
use App\Models\IpBlocklist;
use App\Models\Organization;
use App\Models\OrganizationBranding;
use App\Models\SecurityIncident;
use App\Models\User;
use Barryvdh\DomPDF\Facade\Pdf;
use Carbon\Carbon;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Storage;

class OrganizationReportingService
{
    /**
     * Generate user activity report for an organization
     */
    public function generateUserActivityReport(int $organizationId, ?array $dateRange = null): array
    {
        $organization = Organization::findOrFail($organizationId);

        // Default to last 30 days if no date range provided
        $startDate = isset($dateRange['start'])
            ? Carbon::parse($dateRange['start'])->startOfDay()
            : Carbon::now()->subDays(30)->startOfDay();

        $endDate = isset($dateRange['end'])
            ? Carbon::parse($dateRange['end'])->endOfDay()
            : Carbon::now()->endOfDay();

        $applicationIds = $organization->applications()->pluck('id');

        $totalUsers = $this->members($organizationId)->count();
        $activeUsers = $this->members($organizationId)
            ->whereHas('authenticationLogs', fn (Builder $query): Builder => $query
                ->whereIn('event', AuthenticationLog::SUCCESSFUL_SIGN_INS)
                ->whereBetween('created_at', [$startDate, $endDate]))
            ->count();
        $newUsers = $this->members($organizationId)->whereBetween('created_at', [$startDate, $endDate])->count();
        $mfaEnabledUsers = $totalUsers - $this->withoutMfa($organizationId)->count();

        // Daily login activity
        $dailyLogins = $this->memberLogs($organizationId)
            ->whereIn('event', AuthenticationLog::SUCCESSFUL_SIGN_INS)
            ->whereBetween('created_at', [$startDate, $endDate])
            ->select(
                DB::raw('DATE(created_at) as date'),
                DB::raw('COUNT(*) as count'),
                DB::raw('COUNT(DISTINCT user_id) as unique_users')
            )
            ->groupBy('date')
            ->orderBy('date')
            ->get();

        // Top active users
        $topUsers = $this->members($organizationId)->whereHas('applications', function ($subQuery) use ($applicationIds, $startDate) {
            $subQuery->whereIn('application_id', $applicationIds)
                ->where('user_applications.last_login_at', '>=', $startDate);
        })
            ->with(['applications' => function ($subQuery) use ($applicationIds) {
                $subQuery->whereIn('application_id', $applicationIds)
                    ->withPivot(['last_login_at', 'login_count']);
            }])
            ->get()
            ->map(function ($user) {
                $totalLogins = $user->applications->sum('pivot.login_count');
                $lastLogin = $user->applications->max('pivot.last_login_at');

                return [
                    'id' => $user->id,
                    'name' => $user->name,
                    'email' => $user->email,
                    'total_logins' => $totalLogins,
                    'last_login_at' => $lastLogin,
                    'mfa_enabled' => $user->hasMfaEnabled(),
                ];
            })
            ->sortByDesc('total_logins')
            ->take(20)
            ->values();

        // Failed login attempts
        $failedLogins = $this->memberLogs($organizationId)
            ->whereIn('event', AuthenticationLog::FAILED_SIGN_INS)
            ->whereBetween('created_at', [$startDate, $endDate])
            ->count();

        // Role distribution
        $roleDistribution = $this->memberRoleNames($organizationId)
            ->flatten()
            ->countBy()
            ->map(function ($count, $role) {
                return ['role' => $role, 'count' => $count];
            })
            ->values();

        // Custom role distribution
        $customRoleDistribution = CustomRole::where('organization_id', $organizationId)
            ->get()
            ->map(function ($role) {
                return [
                    'role' => $role->display_name,
                    'count' => $role->users()->count(),
                    'permissions' => count($role->permissions ?? []),
                ];
            });

        return [
            'organization' => [
                'id' => $organization->id,
                'name' => $organization->name,
                'slug' => $organization->slug,
            ],
            'date_range' => [
                'start' => $startDate->toDateString(),
                'end' => $endDate->toDateString(),
            ],
            'user_statistics' => [
                'total_users' => $totalUsers,
                'active_users' => $activeUsers,
                'new_users' => $newUsers,
                'mfa_enabled_users' => $mfaEnabledUsers,
                'mfa_adoption_rate' => $totalUsers > 0 ? round(($mfaEnabledUsers / $totalUsers) * 100, 2) : 0,
            ],
            'login_statistics' => [
                'total_logins' => $dailyLogins->sum('count'),
                'failed_logins' => $failedLogins,
                'unique_active_users' => $activeUsers,
                'success_rate' => $dailyLogins->sum('count') + $failedLogins > 0
                    ? round(($dailyLogins->sum('count') / ($dailyLogins->sum('count') + $failedLogins)) * 100, 2)
                    : 0,
            ],
            'daily_activity' => $dailyLogins,
            'top_users' => $topUsers,
            'role_distribution' => $roleDistribution,
            'custom_role_distribution' => $customRoleDistribution,
            'generated_at' => Carbon::now()->toISOString(),
        ];
    }

    /**
     * Generate application usage report for an organization
     */
    public function generateApplicationUsageReport(int $organizationId): array
    {
        $organization = Organization::findOrFail($organizationId);

        $applications = $organization->applications()
            ->with(['users' => function ($subQuery) {
                $subQuery->withPivot(['last_login_at', 'login_count', 'granted_at']);
            }])
            ->get()
            ->map(function ($app) {
                $totalUsers = $app->users()->count();
                $activeUsers = $app->users->filter(function ($user) {
                    return $user->pivot->last_login_at &&
                           Carbon::parse($user->pivot->last_login_at)->gt(Carbon::now()->subDays(30));
                })->count();

                $totalLogins = $app->users->sum('pivot.login_count');
                $averageLoginsPerUser = $totalUsers > 0 ? round($totalLogins / $totalUsers, 2) : 0;

                // Calculate user engagement score (0-100)
                $engagementScore = 0;
                if ($totalUsers > 0) {
                    $activeUserRate = ($activeUsers / $totalUsers) * 100;
                    $loginFrequency = min($averageLoginsPerUser * 10, 100); // Cap at 100
                    $engagementScore = round(($activeUserRate + $loginFrequency) / 2, 1);
                }

                return [
                    'id' => $app->id,
                    'name' => $app->name,
                    'client_id' => $app->client_id,
                    'is_active' => $app->is_active,
                    'created_at' => $app->created_at,
                    'total_users' => $totalUsers,
                    'active_users' => $activeUsers,
                    'total_logins' => $totalLogins,
                    'average_logins_per_user' => $averageLoginsPerUser,
                    'engagement_score' => $engagementScore,
                    'last_activity' => $app->users->max('pivot.last_login_at'),
                    'redirect_uris' => $app->redirect_uris ?? [],
                    'scopes' => $app->scopes ?? [],
                ];
            });

        // Overall statistics
        $totalApplications = $applications->count();
        $activeApplications = $applications->where('is_active', true)->count();
        $totalAppUsers = $applications->sum('total_users');
        $totalAppLogins = $applications->sum('total_logins');
        $averageEngagement = $applications->avg('engagement_score');

        // Token usage statistics
        $tokenStats = DB::table('oauth_access_tokens')
            ->join('oauth_clients', 'oauth_access_tokens.client_id', '=', 'oauth_clients.id')
            ->join('applications', DB::raw('CAST(oauth_clients.id AS TEXT)'), '=', 'applications.client_id')
            ->where('applications.organization_id', $organizationId)
            ->select(
                'applications.id as application_id',
                'applications.name as application_name',
                DB::raw('COUNT(*) as total_tokens'),
                DB::raw('COUNT(CASE WHEN oauth_access_tokens.revoked = false THEN 1 END) as active_tokens'),
                DB::raw('COUNT(CASE WHEN oauth_access_tokens.revoked = true THEN 1 END) as revoked_tokens')
            )
            ->groupBy('applications.id', 'applications.name')
            ->get();

        // Top applications by engagement score
        $topApplications = $applications->sortByDesc('engagement_score')->take(5)->values();

        // Usage trends (simple daily trend for last 7 days)
        $usageTrends = collect(range(6, 0))->map(function ($daysAgo) use ($applications) {
            $date = Carbon::now()->subDays($daysAgo);

            return [
                'date' => $date->toDateString(),
                'total_logins' => $applications->sum('total_logins'), // Simplified for now
                'active_applications' => $applications->where('is_active', true)->count(),
            ];
        });

        return [
            'organization' => [
                'id' => $organization->id,
                'name' => $organization->name,
                'slug' => $organization->slug,
            ],
            'summary' => [
                'total_applications' => $totalApplications,
                'active_applications' => $activeApplications,
                'total_users_across_apps' => $totalAppUsers,
                'total_logins_across_apps' => $totalAppLogins,
                'average_engagement_score' => round($averageEngagement, 1),
            ],
            'applications' => $applications,
            'token_statistics' => $tokenStats,
            'usage_trends' => $usageTrends,
            'top_applications' => $topApplications,
            'generated_at' => Carbon::now()->toISOString(),
        ];
    }

    /**
     * Generate security audit report for an organization
     */
    public function generateSecurityAuditReport(int $organizationId): array
    {
        /** @var Organization $organization */
        $organization = Organization::findOrFail($organizationId);

        // Security events from the last 90 days
        $startDate = Carbon::now()->subDays(90);

        // Failed login attempts
        $failedLogins = $this->memberLogs($organizationId)
            ->whereIn('event', AuthenticationLog::FAILED_SIGN_INS)
            ->where('created_at', '>=', $startDate)
            ->select(
                DB::raw('DATE(created_at) as date'),
                DB::raw('COUNT(*) as count'),
                DB::raw('COUNT(DISTINCT ip_address) as unique_ips'),
                DB::raw('COUNT(DISTINCT user_id) as affected_users')
            )
            ->groupBy('date')
            ->orderBy('date')
            ->get();

        // Suspicious IP addresses (multiple failed logins)
        $suspiciousIPs = $this->memberLogs($organizationId)
            ->whereIn('event', AuthenticationLog::FAILED_SIGN_INS)
            ->where('created_at', '>=', $startDate)
            ->select(
                'ip_address',
                DB::raw('COUNT(*) as failed_attempts'),
                DB::raw('COUNT(DISTINCT user_id) as affected_users'),
                DB::raw('MAX(created_at) as last_attempt')
            )
            ->groupBy('ip_address')
            ->having(DB::raw('COUNT(*)'), '>=', 10)
            ->orderByDesc(DB::raw('COUNT(*)'))
            ->get();

        // Users without MFA
        $usersWithoutMFA = $this->withoutMfa($organizationId)
            ->select('id', 'name', 'email', 'created_at')
            ->get();

        $privilegedUsers = $this->getPrivilegedUsers($organizationId);

        $tokenRevocations = $this->countAuthEventsSince($organizationId, 'token_revoked', $startDate);

        $passwordChanges = $this->countAuthEventsSince($organizationId, 'password_changed', $startDate);

        // Organization security settings compliance
        $orgSettings = $organization->settings ?? [];
        $securityCompliance = [
            'mfa_required' => $orgSettings['require_mfa'] ?? false,
            'password_policy_enforced' => isset($orgSettings['password_policy']),
            'session_timeout_configured' => isset($orgSettings['session_timeout']),
            'allowed_domains_configured' => ! empty($orgSettings['allowed_domains'] ?? []),
        ];

        $complianceScore = (array_sum($securityCompliance) / count($securityCompliance)) * 100;

        $recentSecurityEvents = $this->getRecentSecurityEvents($organizationId);
        $incidents = SecurityIncident::forOrganization($organizationId)->where('detected_at', '>=', $startDate)->get(['type', 'severity', 'status']);
        $failedLoginAddresses = $this->memberLogs($organizationId)
            ->whereIn('event', AuthenticationLog::FAILED_SIGN_INS)
            ->where('created_at', '>=', $startDate)
            ->select('ip_address');

        return [
            'organization' => [
                'id' => $organization->id,
                'name' => $organization->name,
                'slug' => $organization->slug,
            ],
            'audit_period' => [
                'start' => $startDate->toDateString(),
                'end' => Carbon::now()->toDateString(),
            ],
            'security_summary' => [
                'total_failed_logins' => $failedLogins->sum('count'),
                'suspicious_ips' => $suspiciousIPs->count(),
                'users_without_mfa' => $usersWithoutMFA->count(),
                'privileged_users' => $privilegedUsers->count(),
                'token_revocations' => $tokenRevocations,
                'password_changes' => $passwordChanges,
                'compliance_score' => round($complianceScore, 1),
                'blocked_ips' => IpBlocklist::active()->whereIn('ip_address', $failedLoginAddresses)->distinct()->count('ip_address'),
                'locked_accounts' => AccountLockout::query()
                    ->whereIn('user_id', $this->members($organizationId)->select('id'))
                    ->whereNull('unlocked_at')
                    ->where(fn (Builder $query): Builder => $query->whereNull('unlock_at')->orWhere('unlock_at', '>', now()))
                    ->distinct()
                    ->count('user_id'),
            ],
            'security_incidents' => [
                'total' => $incidents->count(),
                'critical' => $incidents->where('severity', 'critical')->count(),
                'resolved' => $incidents->where('status', 'resolved')->count(),
                'by_type' => $incidents->countBy('type')->sortKeys()->all(),
                'by_severity' => $incidents->countBy('severity')->sortKeys()->all(),
            ],
            'failed_login_trends' => $failedLogins,
            'suspicious_ip_addresses' => $suspiciousIPs,
            'users_without_mfa' => $usersWithoutMFA->map(function ($user) {
                return [
                    'id' => $user->id,
                    'name' => $user->name,
                    'email' => $user->email,
                    'account_age_days' => Carbon::now()->diffInDays($user->created_at),
                ];
            }),
            'privileged_users' => $privilegedUsers,
            'security_compliance' => $securityCompliance,
            'recent_security_events' => $recentSecurityEvents,
            'recommendations' => $this->generateSecurityRecommendations($organization, $usersWithoutMFA->count(), $suspiciousIPs->count(), $complianceScore),
            'generated_at' => Carbon::now()->toISOString(),
        ];
    }

    /**
     * @return Builder<User>
     */
    private function members(int $organizationId): Builder
    {
        return User::query()->where('organization_id', $organizationId);
    }

    /**
     * @return Builder<User>
     */
    private function withoutMfa(int $organizationId): Builder
    {
        return $this->members($organizationId)
            ->where(fn (Builder $query): Builder => $query->whereNull('mfa_methods')->orWhereRaw("CAST(mfa_methods AS TEXT) = '[]'"));
    }

    /**
     * @return Builder<AuthenticationLog>
     */
    private function memberLogs(int $organizationId): Builder
    {
        return AuthenticationLog::query()->whereIn('user_id', $this->members($organizationId)->select('id'));
    }

    /**
     * @return Collection<array-key, Collection<array-key, mixed>>
     */
    private function memberRoleNames(int $organizationId): Collection
    {
        return DB::table('model_has_roles')
            ->join('roles', 'roles.id', '=', 'model_has_roles.role_id')
            ->where('model_has_roles.model_type', (new User)->getMorphClass())
            ->whereIn('model_has_roles.model_id', $this->members($organizationId)->select('id'))
            ->where(fn (QueryBuilder $query): QueryBuilder => $query->whereNull('roles.organization_id')->orWhere('roles.organization_id', $organizationId))
            ->distinct()
            ->get(['model_has_roles.model_id', 'roles.name'])
            ->groupBy('model_id')
            ->map(fn (Collection $assignments): Collection => $assignments->pluck('name'));
    }

    /**
     * Privileged users (admins, owners)
     */
    private function getPrivilegedUsers(int $organizationId): Collection
    {
        $roles = $this->memberRoleNames($organizationId)
            ->filter(fn (Collection $names): bool => $names->intersect(['Super Admin', 'Organization Admin', 'Organization Owner'])->isNotEmpty());

        return $this->members($organizationId)
            ->whereKey($roles->keys())
            ->select('id', 'name', 'email', 'created_at', 'mfa_methods')
            ->get()
            ->map(function (User $user) use ($roles) {
                return [
                    'id' => $user->id,
                    'name' => $user->name,
                    'email' => $user->email,
                    'roles' => $roles[$user->id],
                    'mfa_enabled' => $user->hasMfaEnabled(),
                    'created_at' => $user->created_at,
                ];
            });
    }

    private function countAuthEventsSince(int $organizationId, string $event, Carbon $startDate): int
    {
        return $this->memberLogs($organizationId)
            ->where('event', $event)
            ->where('created_at', '>=', $startDate)
            ->count();
    }

    /**
     * Recent security events (last 30 days)
     */
    private function getRecentSecurityEvents(int $organizationId): Collection
    {
        return $this->memberLogs($organizationId)
            ->whereIn('event', [...AuthenticationLog::FAILED_SIGN_INS, 'token_revoked', 'mfa_failed', 'password_changed'])
            ->where('created_at', '>=', Carbon::now()->subDays(30))
            ->with('user:id,name,email')
            ->orderByDesc('created_at')
            ->limit(100)
            ->get()
            ->map(function ($log) {
                return [
                    'event' => $log->event,
                    'user' => $log->user ? [
                        'id' => $log->user->id,
                        'name' => $log->user->name,
                        'email' => $log->user->email,
                    ] : null,
                    'ip_address' => $log->ip_address,
                    'user_agent' => $log->user_agent,
                    'success' => $log->success,
                    'metadata' => $log->metadata,
                    'created_at' => $log->created_at,
                ];
            });
    }

    /**
     * Export report to PDF format
     */
    public function exportReportToPDF(array $report, string $reportType): string
    {
        $organization = $report['organization'];
        $filename = sprintf(
            '%s_%s_report_%s.pdf',
            $organization['slug'],
            $reportType,
            Carbon::now()->format('Y-m-d_H-i-s')
        );

        // Generate PDF using DOMPDF
        $branding = OrganizationBranding::where('organization_id', $organization['id'])->first();
        $pdf = Pdf::loadView("reports.$reportType", compact('report', 'branding'));
        $pdf->setPaper('a4');

        $exportPath = 'reports/'.$filename;
        Storage::put($exportPath, $pdf->output());

        return $exportPath;
    }

    /**
     * PDF reports have no database row; their name ends in the time of the report
     */
    public function purgeExpiredReports(bool $dryRun = false): int
    {
        $expired = OldFiles::matching(Storage::disk(), 'reports', '/_report_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.pdf$/', now()->subDay());

        return $dryRun ? count($expired) : count(array_filter($expired, fn (string $path): bool => Storage::delete($path)));
    }

    /**
     * Generate security recommendations based on audit findings
     */
    private function generateSecurityRecommendations(Organization $organization, int $usersWithoutMFA, int $suspiciousIPs, float $complianceScore): array
    {
        $recommendations = [];

        if ($usersWithoutMFA > 0) {
            $recommendations[] = [
                'priority' => 'high',
                'category' => 'mfa',
                'title' => 'Enable Multi-Factor Authentication',
                'description' => "There are $usersWithoutMFA users without MFA enabled. Consider enforcing MFA organization-wide.",
                'action' => 'Enable organization-wide MFA requirement in settings.',
            ];
        }

        if ($suspiciousIPs > 0) {
            $recommendations[] = [
                'priority' => 'high',
                'category' => 'security',
                'title' => 'Investigate Suspicious IP Addresses',
                'description' => "Detected $suspiciousIPs IP addresses with multiple failed login attempts.",
                'action' => 'Review suspicious IPs and consider implementing IP allowlists.',
            ];
        }

        if ($complianceScore < 75) {
            $recommendations[] = [
                'priority' => 'medium',
                'category' => 'compliance',
                'title' => 'Improve Security Compliance',
                'description' => "Current compliance score is $complianceScore%. Review security settings.",
                'action' => 'Configure password policies, session timeouts, and domain restrictions.',
            ];
        }

        $orgSettings = $organization->settings ?? [];
        if (! ($orgSettings['require_mfa'] ?? false)) {
            $recommendations[] = [
                'priority' => 'high',
                'category' => 'mfa',
                'title' => 'Require MFA for All Users',
                'description' => 'MFA is not currently required organization-wide.',
                'action' => 'Enable MFA requirement in organization security settings.',
            ];
        }

        if (empty($orgSettings['allowed_domains'] ?? [])) {
            $recommendations[] = [
                'priority' => 'medium',
                'category' => 'access_control',
                'title' => 'Configure Domain Restrictions',
                'description' => 'No domain restrictions are configured for user registration.',
                'action' => 'Set allowed email domains to restrict user registration.',
            ];
        }

        return $recommendations;
    }
}
