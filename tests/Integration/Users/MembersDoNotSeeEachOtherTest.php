<?php

namespace Tests\Integration\Users;

use App\Models\Application;
use App\Models\AuthenticationLog;
use App\Models\CustomRole;
use App\Models\Invitation;
use App\Models\Organization;
use App\Models\SSOSession;
use App\Models\User;
use App\Models\Webhook;
use Illuminate\Routing\Route as RegisteredRoute;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Tests\Integration\IntegrationTestCase;

class MembersDoNotSeeEachOtherTest extends IntegrationTestCase
{
    private Organization $organization;

    private Application $application;

    private User $colleague;

    protected function setUp(): void
    {
        parent::setUp();

        Mail::fake();
        Http::fake();
        $this->organization = Organization::factory()->openToSignUp()->create(['slug' => 'alaska']);
        $this->application = Application::factory()->create(['organization_id' => $this->organization->id]);
        $this->colleague = $this->createUser(['organization_id' => $this->organization->id, 'name' => 'Colleague Zzyzx', 'email' => 'colleague-zzyzx@example.com'], 'User', 'api');
        $this->application->users()->attach($this->colleague, ['granted_at' => now()]);
        AuthenticationLog::factory()->create(['user_id' => $this->colleague->id]);
        $this->createAccessToken($this->colleague, ['openid'], $this->application->passport_client_id);
        SSOSession::factory()->create(['user_id' => $this->colleague->id, 'application_id' => $this->application->id]);
        CustomRole::factory()->forOrganization($this->organization)->create(['created_by' => $this->colleague->id])->assignToUser($this->colleague);
        Webhook::factory()->create(['organization_id' => $this->organization->id]);
        Invitation::factory()->forOrganization($this->organization)->create(['inviter_id' => $this->colleague->id]);
    }

    #[Test]
    public function a_new_member_sees_only_their_own_account(): void
    {
        $this->postJson('/api/v1/auth/register', [
            'name' => 'New Member',
            'email' => 'new@example.com',
            'password' => 'Str0ng!Passw0rd#2026',
            'password_confirmation' => 'Str0ng!Passw0rd#2026',
            'organization_slug' => 'alaska',
            'terms_accepted' => true,
        ])->assertCreated();
        $member = User::where('email', 'new@example.com')->sole();
        $this->application->users()->attach($member, ['granted_at' => now()]);
        $this->actingAsApiUserWithToken($member);

        $this->getJson('/api/v1/users')->assertForbidden();
        $this->getJson("/api/v1/organizations/{$this->organization->id}/users")->assertForbidden();
        $this->getJson("/api/v1/users/{$this->colleague->id}")->assertStatus(403);
        $this->getJson("/api/v1/users/{$member->id}")->assertOk()->assertJsonPath('data.email', 'new@example.com');
        $this->getJson("/api/v1/users/{$member->id}/applications")->assertOk()->assertJsonPath('data.0.id', $this->application->id);
    }

    #[Test]
    #[TestWith(['User'])]
    #[TestWith(['Organization Member'])]
    public function no_read_endpoint_names_a_colleague_to_an_ordinary_member(string $role): void
    {
        $member = $this->createUser(['organization_id' => $this->organization->id], $role, 'api');
        $this->actingAsApiUserWithToken($member);
        [$answered, $leaks] = [0, []];

        foreach ($this->readUrls() as $url) {
            $response = $this->getJson($url);
            $body = $response->baseResponse instanceof StreamedResponse ? $response->streamedContent() : (string) $response->getContent();

            if (stripos($body, 'zzyzx') !== false) {
                $leaks[] = $url;
            }

            $answered += $response->isOk() ? 1 : 0;
        }

        $this->assertSame([], $leaks);
        $this->assertGreaterThan(15, $answered);
    }

    #[Test]
    public function organizations_from_before_lose_the_permission_and_custom_roles_keep_it(): void
    {
        $roles = $this->organization->roles()->with('permissions')->whereIn('name', ['User', 'Organization Member', 'Auditor'])->get();
        $roles->each(fn ($role) => $role->givePermissionTo($this->organization->permissions()->where('name', 'users.read')->where('guard_name', $role->guard_name)->sole()));
        $custom = CustomRole::factory()->forOrganization($this->organization)->create(['permissions' => ['users.read']]);
        $member = $this->createUser(['organization_id' => $this->organization->id], 'User', 'api');
        $this->actingAsApiUserWithToken($member)->getJson('/api/v1/users')->assertOk();

        (require database_path('migrations/2026_12_24_100000_take_users_read_from_ordinary_members.php'))->up();

        $this->getJson('/api/v1/users')->assertForbidden();
        foreach ($roles as $role) {
            $this->assertSame($role->name === 'Auditor', $role->fresh('permissions')->permissions->contains('name', 'users.read'), "{$role->name} ({$role->guard_name})");
            $this->assertTrue($role->fresh('permissions')->permissions->contains('name', 'applications.read'));
        }
        $this->assertSame(['users.read'], $custom->fresh()->permissions);
    }

    /**
     * @return list<string>
     */
    private function readUrls(): array
    {
        $session = SSOSession::sole();
        $urls = [];

        foreach (Route::getRoutes()->getRoutesByMethod()['GET'] as $route) {
            if (! $route instanceof RegisteredRoute || ! str_starts_with($route->uri(), 'api/v1/')) {
                continue;
            }

            $id = match (true) {
                str_contains($route->uri(), 'v1/users/') => $this->colleague->id,
                str_contains($route->uri(), 'v1/applications/') => $this->application->id,
                str_contains($route->uri(), 'v1/webhooks/') => Webhook::sole()->id,
                default => $this->organization->id,
            };
            $urls[] = '/'.preg_replace_callback('/\{(\w+)\??}/', fn (array $match): string => (string) match ($match[1]) {
                'applicationId' => $this->application->id,
                'roleId' => CustomRole::sole()->id,
                'organizationSlug' => $this->organization->slug,
                'session_token', 'sessionId' => $session->session_token,
                'provider' => 'google',
                'token' => 'unknown',
                default => $id,
            }, $route->uri());
        }

        return $urls;
    }
}
