<?php

namespace App\Observers;

use App\Events\EmailVerifiedEvent;
use App\Events\UserCreatedEvent;
use App\Events\UserDeletedEvent;
use App\Events\UserUpdatedEvent;
use App\Models\Application;
use App\Models\User;
use App\Models\UserApplication;
use App\Services\Auth\MfaEnforcementRevoker;
use App\Services\AuthenticationLogService;
use App\Services\CacheInvalidationService;
use App\Services\SSO\SsoSessionManager;
use App\Services\UserRoleService;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use Laravel\Passport\Passport;

class UserObserver
{
    protected CacheInvalidationService $cacheInvalidationService;

    public function __construct(CacheInvalidationService $cacheInvalidationService, private MfaEnforcementRevoker $mfaEnforcementRevoker, private SsoSessionManager $ssoSessions, private UserRoleService $userRoles, private AuthenticationLogService $authenticationLogs)
    {
        $this->cacheInvalidationService = $cacheInvalidationService;
    }

    public function saving(User $user): void
    {
        if ($user->mfa_setup_required && $user->hasMfaEnabled()) {
            $user->mfa_setup_required = false;
        }

        if ($user->exists && $this->changesEmail($user) && ! $user->isDirty('email_verified_at')) {
            $user->email_verified_at = null;
        }

        if ($user->must_confirm_email && $user->email_verified_at !== null) {
            $user->must_confirm_email = false;
        }
    }

    private function changesEmail(User $user): bool
    {
        return $user->isDirty('email') && User::normalizeEmail((string) $user->getOriginal('email')) !== $user->email;
    }

    /**
     * Handle the User "created" event.
     */
    public function created(User $user): void
    {
        $this->cacheInvalidationService->invalidateOrganizationCaches($user->organization_id);

        UserCreatedEvent::dispatch($user);
    }

    /**
     * Handle the User "updated" event.
     */
    public function updated(User $user): void
    {
        if ($user->wasChanged('organization_id')) {
            $this->removeAccessToForeignApplications($user);
            $this->userRoles->removeGrantsOfOtherOrganizations($user);
            $this->cacheInvalidationService->invalidateOrganizationCaches($user->getOriginal('organization_id'));
        }

        $this->cacheInvalidationService->invalidateOrganizationCaches($user->organization_id);

        $this->revokeIfMfaSetUpIsNowRequired($user);

        if ($user->wasChanged('email') && $user->email_verified_at === null) {
            $this->withdrawConfirmationMadeMeanwhile($user);
        }

        if ($user->wasChanged('is_active') && ! $user->is_active) {
            $this->mfaEnforcementRevoker->revokeAllForUser($user);
        }

        if ($user->wasChanged('password')) {
            $this->mfaEnforcementRevoker->revokeAfterPasswordChange($user);
        }

        UserUpdatedEvent::dispatch($user);

        if ($user->wasChanged('email_verified_at') && $user->email_verified_at !== null && $user->getOriginal('email_verified_at') === null) {
            EmailVerifiedEvent::dispatch($user);
        }
    }

    private function withdrawConfirmationMadeMeanwhile(User $user): void
    {
        DB::table('users')->where('id', $user->id)->whereNotNull('email_verified_at')->update(['email_verified_at' => null]);
    }

    private function removeAccessToForeignApplications(User $user): void
    {
        $foreign = fn (Builder $applications): Builder => $applications->where('applications.organization_id', '!=', $user->organization_id);

        $user->applications()->detach($foreign($user->applications()->getQuery())->pluck('applications.id')->all());
        $user->unsetRelation('applications');
        UserApplication::revokeTokens($user->id, $foreign($this->applicationsWithTokens($user))->pluck('id')->all());

        $user->ssoSessions()->whereHas('application', $foreign)->distinct()->pluck('application_id')
            ->each(fn (int $applicationId) => $this->ssoSessions->revokeUserSessions($user->id, $applicationId));
    }

    /**
     * @return Builder<Application>
     */
    private function applicationsWithTokens(User $user): Builder
    {
        $clientIds = Passport::token()->newQuery()->where('user_id', $user->id)->distinct()->pluck('client_id')
            ->merge(Passport::authCode()->newQuery()->where('user_id', $user->id)->distinct()->pluck('client_id'));

        return Application::query()->whereIn('passport_client_id', $clientIds->unique()->all());
    }

    private function revokeIfMfaSetUpIsNowRequired(User $user): void
    {
        $mfaWasRemoved = $user->wasChanged('mfa_methods') && ! empty($user->getOriginal('mfa_methods'));

        if ($user->organization_id === null || $user->hasMfaEnabled() || ! ($mfaWasRemoved || $user->wasChanged('organization_id'))) {
            return;
        }

        if ($user->wasChanged('organization_id')) {
            $user->unsetRelation('organization');
        }

        $this->mfaEnforcementRevoker->revokeForUser($user->loadMissing('organization'));
    }

    /**
     * Handle the User "deleted" event.
     */
    public function deleted(User $user): void
    {
        $this->cacheInvalidationService->invalidateOrganizationCaches($user->organization_id);

        $this->mfaEnforcementRevoker->revokeAllForUser($user);

        if (auth()->check() && ! $user->isForceDeleting()) {
            $this->authenticationLogs->logAuthenticationEvent($user, 'user_deleted_by_admin', array_filter([
                'performed_by' => auth()->id(),
                'reason' => $user->deletionReason,
            ]));
        }

        UserDeletedEvent::dispatch($user);
    }

    /**
     * Handle the User "force deleted" event.
     */
    public function forceDeleted(User $user): void
    {
        $this->cacheInvalidationService->invalidateOrganizationCaches($user->organization_id);
    }
}
