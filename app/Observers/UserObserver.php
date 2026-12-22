<?php

namespace App\Observers;

use App\Events\UserCreatedEvent;
use App\Events\UserDeletedEvent;
use App\Events\UserUpdatedEvent;
use App\Models\Application;
use App\Models\User;
use App\Models\UserApplication;
use App\Services\Auth\MfaEnforcementRevoker;
use App\Services\CacheInvalidationService;
use App\Services\SSO\SsoSessionManager;
use App\Services\UserRoleService;
use Illuminate\Database\Eloquent\Builder;
use Laravel\Passport\Passport;

class UserObserver
{
    protected CacheInvalidationService $cacheInvalidationService;

    public function __construct(CacheInvalidationService $cacheInvalidationService, private MfaEnforcementRevoker $mfaEnforcementRevoker, private SsoSessionManager $ssoSessions, private UserRoleService $userRoles)
    {
        $this->cacheInvalidationService = $cacheInvalidationService;
    }

    public function saving(User $user): void
    {
        if ($user->mfa_setup_required && $user->hasMfaEnabled()) {
            $user->mfa_setup_required = false;
        }
    }

    /**
     * Handle the User "created" event.
     */
    public function created(User $user): void
    {
        $this->cacheInvalidationService->invalidateEndpointCaches('/api/users');

        if ($user->organization_id) {
            $this->cacheInvalidationService->invalidateOrganizationCaches($user->organization_id);
        }

        UserCreatedEvent::dispatch($user);
    }

    /**
     * Handle the User "updated" event.
     */
    public function updated(User $user): void
    {
        $this->cacheInvalidationService->invalidateUserCaches($user->id);
        $this->cacheInvalidationService->invalidateEndpointCaches('/api/users');

        // If organization changed, invalidate both organizations
        if ($user->wasChanged('organization_id')) {
            if ($user->getOriginal('organization_id')) {
                $this->cacheInvalidationService->invalidateOrganizationCaches(
                    $user->getOriginal('organization_id')
                );
            }
            if ($user->organization_id) {
                $this->cacheInvalidationService->invalidateOrganizationCaches($user->organization_id);
            }

            $this->removeAccessToForeignApplications($user);
            $this->userRoles->removeGrantsOfOtherOrganizations($user);
        }

        $this->revokeIfMfaSetUpIsNowRequired($user);

        if ($user->wasChanged('is_active') && ! $user->is_active) {
            $this->mfaEnforcementRevoker->revokeAllForUser($user);
        }

        if ($user->wasChanged('password')) {
            $this->mfaEnforcementRevoker->revokeAfterPasswordChange($user);
        }

        // If permissions-related fields changed, invalidate permission caches
        if ($user->wasChanged(['mfa_methods', 'is_active'])) {
            $this->cacheInvalidationService->invalidateUserPermissionCaches($user->id);
        }

        UserUpdatedEvent::dispatch($user);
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
        $this->cacheInvalidationService->invalidateUserCaches($user->id);
        $this->cacheInvalidationService->invalidateEndpointCaches('/api/users');

        if ($user->organization_id) {
            $this->cacheInvalidationService->invalidateOrganizationCaches($user->organization_id);
        }

        $this->mfaEnforcementRevoker->revokeAllForUser($user);

        UserDeletedEvent::dispatch($user);
    }

    /**
     * Handle the User "force deleted" event.
     */
    public function forceDeleted(User $user): void
    {
        $this->cacheInvalidationService->invalidateUserCaches($user->id);
        $this->cacheInvalidationService->invalidateEndpointCaches('/api/users');

        if ($user->organization_id) {
            $this->cacheInvalidationService->invalidateOrganizationCaches($user->organization_id);
        }
    }
}
