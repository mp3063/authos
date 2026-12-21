<?php

namespace App\Services\Auth;

use App\Models\SocialAccount;
use App\Models\User;
use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Collection;

class SocialLinkAuditor
{
    private const UNVERIFIED_PROVIDERS = ['facebook', 'twitter', 'linkedin'];

    private const CREATED_WITH_ACCOUNT_SECONDS = 60;

    public function __construct(private readonly int $chunkSize = 500) {}

    /**
     * @return Collection<int, array{user_id: int, email: string, provider: string, source: 'social_accounts'|'users.provider', reason: 'unverified_provider'|'google_unverified'|'legacy_column', linked_at: ?string, user_created_at: string, has_password: bool}>
     */
    public function suspiciousLinks(CarbonInterface $before): Collection
    {
        $links = SocialAccount::query()
            ->with(['user' => fn (BelongsTo $user): BelongsTo => $user->withTrashed()])
            ->whereIn('provider', [...self::UNVERIFIED_PROVIDERS, 'google'])
            ->where('created_at', '<', $before)
            ->lazyById($this->chunkSize)
            ->filter(fn (SocialAccount $link): bool => $link->user !== null && $this->wasLinkedLater($link))
            ->filter(fn (SocialAccount $link): bool => $link->provider !== 'google' || ($link->provider_data['raw']['email_verified'] ?? null) !== true)
            ->map(fn (SocialAccount $link): array => [
                'user_id' => $link->user->id,
                'email' => $link->user->email,
                'provider' => $link->provider,
                'source' => 'social_accounts',
                'reason' => $link->provider === 'google' ? 'google_unverified' : 'unverified_provider',
                'linked_at' => $link->created_at->toDateTimeString(),
                'user_created_at' => $link->user->created_at->toDateTimeString(),
                'has_password' => $link->user->password !== null,
            ]);

        $legacyColumns = User::query()
            ->withTrashed()
            ->whereIn('provider', [...self::UNVERIFIED_PROVIDERS, 'google'])
            ->whereNotNull('password')
            ->lazyById($this->chunkSize)
            ->filter(fn (User $user): bool => $user->provider !== 'google' || ($user->provider_data['raw']['email_verified'] ?? null) !== true)
            ->map(fn (User $user): array => [
                'user_id' => $user->id,
                'email' => $user->email,
                'provider' => $user->provider,
                'source' => 'users.provider',
                'reason' => $user->provider === 'google' ? 'google_unverified' : 'legacy_column',
                'linked_at' => null,
                'user_created_at' => $user->created_at->toDateTimeString(),
                'has_password' => true,
            ]);

        return $links->concat($legacyColumns)->values()->collect();
    }

    private function wasLinkedLater(SocialAccount $link): bool
    {
        return $link->created_at->gt($link->user->created_at->copy()->addSeconds(self::CREATED_WITH_ACCOUNT_SECONDS));
    }
}
