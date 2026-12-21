<?php

namespace Tests\Integration\Security;

use App\Models\SocialAccount;
use App\Models\User;
use App\Services\Auth\SocialLinkAuditor;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class AuditSocialLinksCommandTest extends IntegrationTestCase
{
    #[Test]
    public function it_lists_a_facebook_link_added_after_the_account_existed(): void
    {
        $user = $this->userCreatedDaysAgo('existing@example.com', 3);
        $this->linkCreatedAt($user, 'facebook', now()->subDays(2));

        $this->artisan('auth:audit-social-links')
            ->expectsOutputToContain('existing@example.com')
            ->expectsOutputToContain('unverified_provider')
            ->expectsOutputToContain('Suspicious links: 1')
            ->assertSuccessful();
    }

    #[Test]
    public function it_skips_a_link_created_with_the_account(): void
    {
        $user = $this->userCreatedDaysAgo('created-by-social@example.com', 3);
        $this->linkCreatedAt($user, 'facebook', $user->created_at->copy()->addSeconds(30));

        $this->artisan('auth:audit-social-links')
            ->doesntExpectOutputToContain('created-by-social@example.com')
            ->expectsOutputToContain('Suspicious links: 0')
            ->assertSuccessful();
    }

    #[Test]
    public function it_lists_a_google_link_whose_email_was_not_verified(): void
    {
        $unverified = $this->userCreatedDaysAgo('google-unverified@example.com', 3);
        $this->linkCreatedAt($unverified, 'google', now()->subDays(2), ['raw' => ['email_verified' => false]]);
        $verified = $this->userCreatedDaysAgo('google-verified@example.com', 3);
        $this->linkCreatedAt($verified, 'google', now()->subDays(2), ['raw' => ['email_verified' => true]]);

        $this->artisan('auth:audit-social-links')
            ->expectsOutputToContain('google-unverified@example.com')
            ->expectsOutputToContain('google_unverified')
            ->doesntExpectOutputToContain('google-verified@example.com')
            ->expectsOutputToContain('Suspicious links: 1')
            ->assertSuccessful();
    }

    #[Test]
    public function it_skips_links_created_after_the_before_option(): void
    {
        $user = $this->userCreatedDaysAgo('linked-after-fix@example.com', 5);
        $this->linkCreatedAt($user, 'linkedin', now()->subDay());

        $this->artisan('auth:audit-social-links', ['--before' => now()->subDays(2)->toDateTimeString()])
            ->doesntExpectOutputToContain('linked-after-fix@example.com')
            ->expectsOutputToContain('Suspicious links: 0')
            ->assertSuccessful();
    }

    #[Test]
    public function it_lists_legacy_provider_columns_on_users_with_a_password(): void
    {
        $this->userCreatedDaysAgo('legacy-twitter@example.com', 3, ['provider' => 'twitter', 'provider_id' => 'twitter-legacy']);
        $this->userCreatedDaysAgo('social-only@example.com', 3, ['provider' => 'twitter', 'provider_id' => 'twitter-social', 'password' => null]);

        $this->artisan('auth:audit-social-links')
            ->expectsOutputToContain('legacy-twitter@example.com')
            ->expectsOutputToContain('legacy_column')
            ->doesntExpectOutputToContain('social-only@example.com')
            ->expectsOutputToContain('Suspicious links: 1')
            ->assertSuccessful();
    }

    #[Test]
    public function it_lists_an_unverified_legacy_google_column_on_a_user_with_a_password(): void
    {
        $this->userCreatedDaysAgo('legacy-google@example.com', 3, ['provider' => 'google', 'provider_id' => 'google-legacy', 'provider_data' => ['raw' => ['email_verified' => false]]]);
        $this->userCreatedDaysAgo('legacy-google-verified@example.com', 3, ['provider' => 'google', 'provider_id' => 'google-verified', 'provider_data' => ['raw' => ['email_verified' => true]]]);

        $this->artisan('auth:audit-social-links')
            ->expectsOutputToContain('legacy-google@example.com')
            ->expectsOutputToContain('google_unverified')
            ->doesntExpectOutputToContain('legacy-google-verified@example.com')
            ->expectsOutputToContain('Suspicious links: 1')
            ->assertSuccessful();
    }

    #[Test]
    public function it_changes_nothing(): void
    {
        $user = $this->userCreatedDaysAgo('unchanged@example.com', 3, ['provider' => 'facebook', 'provider_id' => 'facebook-legacy']);
        $this->linkCreatedAt($user, 'facebook', now()->subDays(2));
        $socialAccountsBefore = DB::table('social_accounts')->get()->toArray();
        $usersBefore = DB::table('users')->get()->toArray();

        $this->artisan('auth:audit-social-links')->assertSuccessful();

        $this->assertEquals($socialAccountsBefore, DB::table('social_accounts')->get()->toArray());
        $this->assertEquals($usersBefore, DB::table('users')->get()->toArray());
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    private function userCreatedDaysAgo(string $email, int $days, array $attributes = []): User
    {
        $user = User::factory()->create(['email' => $email, ...$attributes]);
        $user->forceFill(['created_at' => now()->subDays($days)])->saveQuietly();

        return $user->fresh();
    }

    /**
     * @param  array<string, mixed>  $providerData
     */
    private function linkCreatedAt(User $user, string $provider, mixed $createdAt, array $providerData = []): void
    {
        $link = SocialAccount::create([
            'user_id' => $user->id,
            'provider' => $provider,
            'provider_id' => "{$provider}-{$user->id}",
            'email' => $user->email,
            'provider_data' => $providerData,
        ]);
        $link->forceFill(['created_at' => $createdAt])->saveQuietly();
    }

    #[Test]
    public function it_audits_more_links_than_one_chunk(): void
    {
        foreach (range(1, 3) as $number) {
            $this->linkCreatedAt($this->userCreatedDaysAgo("linked-{$number}@example.com", 3), 'facebook', now()->subDays(2));
            $this->userCreatedDaysAgo("legacy-{$number}@example.com", 3, ['provider' => 'twitter', 'provider_id' => "twitter-{$number}"]);
        }
        $largestResult = 0;
        Event::listen('eloquent.retrieved: '.SocialAccount::class, function () use (&$largestResult): void {
            $largestResult++;
        });
        DB::listen(function (QueryExecuted $query) use (&$largestResult): void {
            $this->assertLessThanOrEqual(2, $largestResult, 'One query loaded more than a chunk.');
            $largestResult = 0;
        });

        $links = (new SocialLinkAuditor(2))->suspiciousLinks(now());

        $this->assertEqualsCanonicalizing(
            ['linked-1@example.com', 'linked-2@example.com', 'linked-3@example.com', 'legacy-1@example.com', 'legacy-2@example.com', 'legacy-3@example.com'],
            $links->pluck('email')->all(),
        );
    }
}
