<?php

namespace App\Services\Auth;

use App\Models\Organization;
use App\Models\SSOSession;
use App\Models\User;
use App\Services\SSO\SsoSessionManager;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Session;
use Laravel\Passport\AccessToken;
use Laravel\Passport\Token;

class MfaEnforcementRevoker
{
    private const NONE = ['access' => 0, 'refresh' => 0, 'sso' => 0];

    public function __construct(private int $chunkSize = 500) {}

    /**
     * @return array{access: int, refresh: int, sso: int}
     */
    public function revokeForAllOrganizations(bool $dryRun = false): array
    {
        $totals = self::NONE;

        Organization::query()->chunkById(100, function (Collection $organizations) use ($dryRun, &$totals) {
            foreach ($organizations as $organization) {
                $totals = $this->sum($totals, $this->revokeForOrganization($organization, $dryRun));
            }
        });

        return $totals;
    }

    /**
     * @return array{access: int, refresh: int, sso: int}
     */
    public function revokeForOrganization(Organization $organization, bool $dryRun = false): array
    {
        $totals = self::NONE;

        if (! $organization->requiresMfa()) {
            return $totals;
        }

        $organization->organizationUsers()->withTrashed()->chunkById($this->chunkSize, function (Collection $users) use ($organization, $dryRun, &$totals) {
            $userIds = $users
                ->each(fn (User $user) => $user->setRelation('organization', $organization))
                ->filter(fn (User $user) => $user->mustSetUpMfa())
                ->modelKeys();

            if ($userIds !== []) {
                $totals = $this->sum($totals, $this->revoke($userIds, $dryRun));
            }
        });

        return $totals;
    }

    /**
     * @return array{access: int, refresh: int, sso: int}
     */
    public function revokeForUser(User $user): array
    {
        return $user->mustSetUpMfa() ? $this->revoke([$user->getKey()], false) : self::NONE;
    }

    /**
     * @return array{access: int, refresh: int, sso: int}
     */
    public function revokeAllForUser(User $user): array
    {
        $this->endWebSessions([$user->getKey()]);

        return $this->revoke([$user->getKey()], false);
    }

    public function revokeAfterPasswordChange(User $user): void
    {
        $isCurrentWebUser = Auth::guard('web')->hasUser() && Auth::guard('web')->id() === $user->getKey();

        $this->endWebSessions([$user->getKey()], $isCurrentWebUser ? Session::getId() : null);
        Password::broker()->deleteToken($user);

        if ($isCurrentWebUser) {
            Session::put(WebSignIn::SESSION_VERSION_KEY, $user->currentSessionVersion());
        }

        $token = $user->currentAccessToken();

        $this->revoke([$user->getKey()], false, $token instanceof AccessToken || $token instanceof Token ? $token->id : null);
    }

    /**
     * @return array{access: int, refresh: int, sso: int}
     */
    public function revokeAllForOrganizationMembers(Organization $organization): array
    {
        $totals = self::NONE;

        $organization->organizationUsers()->withTrashed()->chunkById($this->chunkSize, function (Collection $users) use (&$totals) {
            $userIds = $users->reject(fn (User $user) => $user->isSuperAdmin())->modelKeys();

            if ($userIds !== []) {
                $this->endWebSessions($userIds);
                $totals = $this->sum($totals, $this->revoke($userIds, false));
            }
        });

        return $totals;
    }

    /**
     * @param  array<int, int|string>  $userIds
     */
    public function endWebSessions(array $userIds, ?string $keptSessionId = null): void
    {
        if (config('session.driver') === 'database') {
            DB::connection(config('session.connection'))->table(config('session.table'))
                ->whereIn('user_id', $userIds)
                ->when($keptSessionId, fn (Builder $query, string $id): Builder => $query->where('id', '!=', $id))
                ->delete();
        }

        DB::table('users')->whereIn('id', $userIds)->update([
            'remember_token' => null,
            'session_version' => DB::raw('session_version + 1'),
        ]);
    }

    public function revokeClientTokens(Organization $organization): void
    {
        DB::table('oauth_access_tokens')
            ->whereNull('user_id')
            ->whereIn('client_id', $organization->applications()->whereNotNull('passport_client_id')->pluck('passport_client_id'))
            ->update(['revoked' => true]);
    }

    /**
     * @param  array<int, int|string>  $userIds
     * @return array{access: int, refresh: int, sso: int}
     */
    private function revoke(array $userIds, bool $dryRun, ?string $keptTokenId = null): array
    {
        $accessTokens = DB::table('oauth_access_tokens')
            ->whereIn('user_id', $userIds)
            ->when($keptTokenId, fn (Builder $query, string $id): Builder => $query->where('id', '!=', $id))
            ->where('revoked', false);
        $refreshTokens = DB::table('oauth_refresh_tokens')
            ->where('revoked', false)
            ->when($keptTokenId, fn (Builder $query, string $id): Builder => $query->where('access_token_id', '!=', $id))
            ->whereIn('access_token_id', DB::table('oauth_access_tokens')->whereIn('user_id', $userIds)->select('id'));
        $sessions = SSOSession::query()->whereIn('user_id', $userIds)->active();

        $counts = [
            'access' => (clone $accessTokens)->count(),
            'refresh' => (clone $refreshTokens)->count(),
            'sso' => (clone $sessions)->count(),
        ];

        if (! $dryRun) {
            $refreshTokens->update(['revoked' => true]);
            $accessTokens->update(['revoked' => true]);
            DB::table('oauth_auth_codes')->whereIn('user_id', $userIds)->where('revoked', false)->update(['revoked' => true]);
            app(SsoSessionManager::class)->endSessions($sessions);
            SSOSession::query()->whereIn('user_id', $userIds)->pending()->delete();
        }

        return $counts;
    }

    /**
     * @param  array{access: int, refresh: int, sso: int}  $totals
     * @param  array{access: int, refresh: int, sso: int}  $counts
     * @return array{access: int, refresh: int, sso: int}
     */
    private function sum(array $totals, array $counts): array
    {
        return [
            'access' => $totals['access'] + $counts['access'],
            'refresh' => $totals['refresh'] + $counts['refresh'],
            'sso' => $totals['sso'] + $counts['sso'],
        ];
    }
}
