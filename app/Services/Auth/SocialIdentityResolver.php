<?php

namespace App\Services\Auth;

use App\Models\SocialAccount;
use App\Models\User;
use Illuminate\Database\Eloquent\Collection;
use Laravel\Socialite\Contracts\User as SocialiteUser;

class SocialIdentityResolver
{
    public const string EMAIL_TAKEN_TITLE = 'An account with this email already exists.';

    public const string EMAIL_TAKEN_HINT = 'Sign in with your password and connect the provider there. If you do not know the password, reset it first.';

    public const string EMAIL_TAKEN_MESSAGE = self::EMAIL_TAKEN_TITLE.' '.self::EMAIL_TAKEN_HINT;

    public function resolve(string $provider, SocialiteUser $socialUser): SocialResolution
    {
        $mayLinkByEmail = $this->providerVouchesForEmail($provider, $socialUser);
        $linkedUser = $this->linkedUser($provider, $socialUser);

        if ($linkedUser !== null) {
            return new SocialResolution($linkedUser, true, $mayLinkByEmail, false);
        }

        $emailOwners = $this->emailOwners($socialUser->getEmail());

        if ($emailOwners->isEmpty()) {
            $deletedOwner = filled($socialUser->getEmail()) ? User::onlyTrashed()->forEmail($socialUser->getEmail())->first() : null;

            return new SocialResolution($deletedOwner, false, $mayLinkByEmail, $deletedOwner !== null);
        }

        $mayLinkToOwner = $mayLinkByEmail && $emailOwners->count() === 1 && $emailOwners->first()->email_verified_at !== null;

        return new SocialResolution($mayLinkToOwner ? $emailOwners->first() : null, false, $mayLinkToOwner, true);
    }

    /**
     * @return Collection<int, User>
     */
    private function emailOwners(?string $email): Collection
    {
        if (blank($email)) {
            return new Collection;
        }

        if (! mb_check_encoding($email, 'ASCII')) {
            return User::query()->forEmail($email)->get();
        }

        return User::query()
            ->whereRaw('lower(email) = ?', [strtolower($email)])
            ->get()
            ->filter(fn (User $owner): bool => strtolower($owner->email) === strtolower($email))
            ->values();
    }

    public function linkedUser(string $provider, SocialiteUser $socialUser): ?User
    {
        $providerId = (string) $socialUser->getId();

        return SocialAccount::query()
            ->where('provider', $provider)
            ->where('provider_id', $providerId)
            ->first()
            ?->user
            ?? User::findBySocialProvider($provider, $providerId);
    }

    public static function canVouchForEmail(string $provider): bool
    {
        return in_array($provider, ['google', 'linkedin', 'github'], true);
    }

    public function providerVouchesForEmail(string $provider, SocialiteUser $socialUser): bool
    {
        if (blank($socialUser->getEmail())) {
            return false;
        }

        return match ($provider) {
            'google', 'linkedin' => ($socialUser->getRaw()['email_verified'] ?? null) === true,
            'github' => true,
            default => false,
        };
    }
}
