<?php

namespace Tests\Integration\BulkOperations;

use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\Organization;
use App\Models\User;
use App\Services\UserRoleService;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use Laravel\Passport\Token;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Spatie\Activitylog\Models\Activity;
use Tests\Integration\IntegrationTestCase;

class BulkAccessRevocationTest extends IntegrationTestCase
{
    private Organization $organization;

    private User $member;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = Organization::factory()->create();
        $this->member = User::factory()->create(['organization_id' => $this->organization->id]);
        $admin = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        $this->actingAsApiUserWithToken($admin);
    }

    #[Test]
    public function it_revokes_access_and_tokens_of_every_given_application_only(): void
    {
        [$first, $second, $kept] = $this->grantedApplications(3);
        $revokedTokens = [$this->tokenFor($first)->id, $this->tokenFor($second)->id];
        $keptToken = $this->tokenFor($kept);

        $this->postJson("/api/v1/organizations/{$this->organization->id}/bulk/revoke-access", [
            'user_ids' => [$this->member->id],
            'application_ids' => [$first->id, $second->id],
        ])->assertOk();

        $this->assertSame([$kept->id], $this->member->applications()->pluck('applications.id')->all());
        $this->assertSame(0, Token::whereKey($revokedTokens)->count());
        $this->assertNotNull($keptToken->fresh());
    }

    #[Test]
    public function it_revokes_tokens_of_a_user_without_an_access_row(): void
    {
        $application = Application::factory()->create(['organization_id' => $this->organization->id]);
        $token = $this->tokenFor($application);

        $this->postJson("/api/v1/organizations/{$this->organization->id}/bulk/revoke-access", [
            'user_ids' => [$this->member->id],
            'application_ids' => [$application->id],
        ])->assertOk();

        $this->assertNull($token->fresh());
    }

    #[Test]
    #[TestWith(['/api/v1/users/{user}/applications/{application}'])]
    #[TestWith(['/api/v1/organizations/{organization}/users/{user}/applications/{application}'])]
    #[TestWith(['/api/v1/applications/{application}/users/{user}'])]
    public function it_revokes_tokens_without_an_access_row_on_the_single_user_endpoints(string $uri): void
    {
        $application = Application::factory()->create(['organization_id' => $this->organization->id]);
        $token = $this->tokenFor($application);

        $response = $this->deleteJson(strtr($uri, [
            '{user}' => $this->member->id,
            '{application}' => $application->id,
            '{organization}' => $this->organization->id,
        ]));

        $this->assertContains($response->status(), [400, 404]);
        $this->assertNull($token->fresh());
    }

    #[Test]
    public function it_asks_for_an_application_or_a_reason(): void
    {
        $this->postJson("/api/v1/organizations/{$this->organization->id}/bulk/revoke-access", [
            'user_ids' => [$this->member->id],
        ])->assertUnprocessable()->assertJsonValidationErrors(['application_id']);
    }

    #[Test]
    public function it_revokes_tokens_when_the_user_api_revokes_access(): void
    {
        [$application, $kept] = $this->grantedApplications(2);
        $token = $this->tokenFor($application);
        $keptToken = $this->tokenFor($kept);

        $this->deleteJson("/api/v1/users/{$this->member->id}/applications/{$application->id}")->assertOk();

        $this->assertNull($token->fresh());
        $this->assertNotNull($keptToken->fresh());
    }

    #[Test]
    public function every_member_is_counted_once_and_strangers_are_named(): void
    {
        [$application] = $this->grantedApplications(1);
        $stranger = User::factory()->create(['organization_id' => Organization::factory()->create()->id]);
        $userIds = [$this->member->id, $this->member->id, $stranger->id];

        foreach ([['application_ids' => [$application->id]], ['reason' => 'left the company']] as $what) {
            $this->postJson("/api/v1/organizations/{$this->organization->id}/bulk/revoke-access", ['user_ids' => $userIds, ...$what])
                ->assertOk()
                ->assertJsonPath('data.summary', ['total_revocations' => 2, 'successful' => 1, 'failed' => 1, 'success_rate' => 50])
                ->assertJsonPath('data.failed.*.user_id', [$stranger->id]);
        }
    }

    #[Test]
    public function a_revocation_is_recorded_for_the_member_it_changed(): void
    {
        [$application] = $this->grantedApplications(1);
        $other = User::factory()->create(['organization_id' => $this->organization->id]);

        $this->postJson("/api/v1/organizations/{$this->organization->id}/bulk/revoke-access", ['user_ids' => [$this->member->id, $other->id], 'application_ids' => [$application->id], 'reason' => 'left the company'])->assertOk();

        $entry = AuthenticationLog::where('event', 'application_access_revoked')->sole();
        $this->assertSame([$this->member->id, [$application->id], auth()->id()], [$entry->user_id, $entry->metadata['application_ids'], $entry->metadata['revoked_by']]);
        $this->assertSame('left the company', $entry->metadata['reason']);
        $this->assertSame('left the company', Activity::where('description', 'Bulk application access revocation')->sole()->properties['reason']);
    }

    #[Test]
    #[TestWith(['applications'])]
    #[TestWith(['roles'])]
    public function a_member_whose_revocation_cannot_be_recorded_keeps_access_and_the_others_lose_it(string $what): void
    {
        [$application] = $this->grantedApplications(1);
        $role = $this->organization->createRole('Night Shift');
        $other = User::factory()->create(['organization_id' => $this->organization->id]);
        $other->applications()->attach($application, ['granted_at' => now()]);
        foreach ([$this->member, $other] as $user) {
            app(UserRoleService::class)->assignRole($user, (string) $role->id);
        }
        AuthenticationLog::creating(fn (AuthenticationLog $entry) => $entry->user_id === $this->member->id ? throw new RuntimeException('log is down') : null);

        $this->postJson("/api/v1/organizations/{$this->organization->id}/bulk/revoke-access", [
            'user_ids' => [$this->member->id, $other->id],
            ...($what === 'roles' ? ['reason' => 'left the company'] : ['application_ids' => [$application->id]]),
        ])->assertOk()->assertJsonPath('data.revoked_count', 1)->assertJsonPath('data.failed.*.user_id', [$this->member->id]);

        $left = fn (User $user): int => $what === 'roles' ? app(UserRoleService::class)->assignedRoleIds($user)->count() : $user->applications()->count();
        $this->assertSame([1, 0], [$left($this->member), $left($other)]);
    }

    /**
     * @return Collection<int, Application>
     */
    private function grantedApplications(int $count): Collection
    {
        return Application::factory()->count($count)->create(['organization_id' => $this->organization->id])
            ->each(fn (Application $application) => $this->member->applications()->attach($application, ['granted_at' => now()]));
    }

    private function tokenFor(Application $application): Token
    {
        return Token::forceCreate([
            'id' => Str::random(80),
            'user_id' => $this->member->id,
            'client_id' => $application->passport_client_id,
            'scopes' => [],
            'revoked' => false,
            'expires_at' => now()->addHour(),
        ]);
    }
}
