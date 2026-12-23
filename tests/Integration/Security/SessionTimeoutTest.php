<?php

namespace Tests\Integration\Security;

use App\Http\Middleware\EndStaleWebSessions;
use App\Models\User;
use App\Services\Auth\WebSignIn;
use Filament\Http\Middleware\Authenticate;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Livewire\Mechanisms\HandleRequests\HandleRequests;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class SessionTimeoutTest extends IntegrationTestCase
{
    private const array POLL = ['method' => '$refresh', 'params' => [], 'metadata' => ['type' => 'poll']];

    private const array CHILD_COMMIT = ['method' => '$commit', 'params' => [], 'metadata' => []];

    private const array CLICK = ['method' => '$refresh', 'params' => [], 'metadata' => []];

    #[Test]
    #[TestWith(['/account/connections', '/login'])]
    #[TestWith(['/admin', '/admin/login'])]
    public function an_idle_session_ends(string $page, string $login): void
    {
        $this->signedInOwner(600);

        $this->travel(9)->minutes();
        $this->visit($page)->assertOk();
        $this->travel(9)->minutes();
        $this->visit($page)->assertOk();
        $this->travel(11)->minutes();
        $this->visit($page)->assertRedirect($login);
        $this->assertGuest('web');
    }

    #[Test]
    public function the_time_before_the_first_page_counts(): void
    {
        $this->signedInOwner(600);

        $this->travel(11)->minutes();

        $this->visit('/account/connections')->assertRedirect('/login');
    }

    #[Test]
    #[TestWith([null])]
    #[TestWith([3600])]
    public function a_session_within_the_limit_goes_on(?int $timeout): void
    {
        $this->signedInOwner($timeout);

        $this->travel(50)->minutes();

        $this->visit('/admin')->assertOk();
    }

    #[Test]
    public function a_shorter_timeout_applies_to_running_sessions(): void
    {
        $owner = $this->signedInOwner(3600);
        $this->visit('/admin')->assertOk();
        $owner->organization->update(['settings' => ['session_timeout' => 300]]);

        $this->travel(6)->minutes();

        $this->visit('/admin')->assertRedirect('/admin/login');
    }

    #[Test]
    #[TestWith([[self::POLL]])]
    #[TestWith([[self::POLL, self::CHILD_COMMIT]])]
    public function an_open_dashboard_that_only_polls_times_out(array $calls): void
    {
        $this->signedInOwner(600);
        $snapshot = $this->snapshot();

        $this->travel(6)->minutes();
        $this->livewire($snapshot, $calls)->assertOk();
        $this->travel(6)->minutes();

        $this->visit('/admin')->assertRedirect('/admin/login');
    }

    #[Test]
    public function a_session_from_before_this_check_times_out_while_it_polls(): void
    {
        $this->signedInOwner(600);
        $snapshot = $this->snapshot();
        session()->forget(WebSignIn::LAST_ACTIVITY_KEY);

        $this->livewire($snapshot, [self::POLL])->assertOk();
        $this->travel(11)->minutes();

        $this->visit('/admin')->assertRedirect('/admin/login');
    }

    #[Test]
    public function a_sign_out_after_the_timeout_reaches_the_login_page_before_the_csrf_check(): void
    {
        $order = array_flip(app('router')->gatherRouteMiddleware(Route::getRoutes()->getByName('filament.admin.auth.logout')));

        $this->assertLessThan($order[Authenticate::class], $order[EndStaleWebSessions::class]);
        $this->assertLessThan($order[PreventRequestForgery::class], $order[Authenticate::class]);
    }

    #[Test]
    public function a_user_without_an_organization_has_no_timeout(): void
    {
        $admin = $this->createSuperAdmin(['password' => Hash::make('password123')]);
        $admin->update(['organization_id' => null]);
        $this->signIn($admin->fresh());

        $this->travel(110)->minutes();

        $this->visit('/admin')->assertOk();
    }

    #[Test]
    public function a_poll_after_the_timeout_leads_to_the_login_page(): void
    {
        $this->signedInOwner(600);
        $snapshot = $this->snapshot();

        $this->travel(11)->minutes();

        $this->livewire($snapshot, [self::POLL])->assertRedirect('/admin/login');
        $this->assertGuest('web');
    }

    #[Test]
    #[TestWith([[self::CLICK]])]
    #[TestWith([[self::CHILD_COMMIT]])]
    #[TestWith([[self::POLL, self::CLICK]])]
    #[TestWith([[]])]
    public function work_on_a_panel_page_keeps_the_session(array $calls): void
    {
        $this->signedInOwner(600);
        $snapshot = $this->snapshot();

        $this->travel(6)->minutes();
        $this->livewire($snapshot, $calls)->assertOk();
        $this->travel(6)->minutes();

        $this->livewire($snapshot, [self::POLL])->assertOk();
    }

    #[Test]
    public function a_poll_that_sends_changed_fields_keeps_the_session(): void
    {
        $this->signedInOwner(600);
        $snapshot = $this->snapshot();

        $this->travel(6)->minutes();
        $this->livewire($snapshot, [self::POLL], ['tableSearch' => 'anna'])->assertOk();
        $this->travel(6)->minutes();

        $this->livewire($snapshot, [self::POLL])->assertOk();
    }

    #[Test]
    #[TestWith([null, true])]
    #[TestWith([3600, false])]
    public function remember_me_does_not_bring_back_a_session_with_a_timeout(?int $timeout, bool $signedIn): void
    {
        $recaller = Auth::guard('web')->getRecallerName();
        $cookie = $this->signIn($this->owner($timeout), true)->getCookie($recaller)->getValue();
        session()->flush();

        $answer = $this->withCookie($recaller, $cookie)->visit('/account/connections');

        $signedIn ? $answer->assertOk() : $answer->assertRedirect('/login')->assertCookieExpired($recaller);
        $this->assertSame($signedIn, Auth::guard('web')->check());
    }

    #[Test]
    public function an_idle_user_signs_in_again_before_an_application_gets_a_code(): void
    {
        $owner = $this->owner(600);
        $application = $this->createOAuthApplication(['organization_id' => $owner->organization_id]);
        $owner->applications()->attach($application, ['granted_at' => now()]);
        $this->signIn($owner);
        $url = '/oauth/authorize?'.http_build_query($this->generateOAuthParameters($application));

        $this->travel(11)->minutes();

        $this->visit($url)->assertRedirect('/login');
        $this->assertStringContainsString('/oauth/authorize', session('url.intended'));
        $this->signIn($owner);
        $this->visit($url)->assertOk();
    }

    private function owner(?int $timeout): User
    {
        $owner = $this->createUser(['password' => Hash::make('password123')], 'Organization Owner', 'web');
        $owner->organization->update(['settings' => $timeout === null ? [] : ['session_timeout' => $timeout]]);

        return $owner;
    }

    private function signedInOwner(?int $timeout): User
    {
        $owner = $this->owner($timeout);
        $this->signIn($owner);

        return $owner;
    }

    private function signIn(User $user, bool $remember = false): TestResponse
    {
        return $this->post('/login', ['email' => $user->email, 'password' => 'password123', 'remember' => $remember])->assertSessionHasNoErrors();
    }

    private function visit(string $uri): TestResponse
    {
        auth()->forgetGuards();

        return $this->get($uri);
    }

    private function snapshot(): string
    {
        preg_match('/wire:snapshot="([^"]*tableSearch[^"]*)"/', (string) $this->visit('/admin/users')->assertOk()->getContent(), $matches);

        return htmlspecialchars_decode($matches[1], ENT_QUOTES);
    }

    /**
     * @param  array<int, array<string, mixed>>  $calls
     * @param  array<string, mixed>  $updates
     */
    private function livewire(string $snapshot, array $calls, array $updates = []): TestResponse
    {
        auth()->forgetGuards();

        return $this->withHeaders(['X-Livewire' => '1'])->postJson(app(HandleRequests::class)->getUpdateUri(), [
            'components' => [['snapshot' => $snapshot, 'updates' => (object) $updates, 'calls' => $calls]],
        ], ['Accept' => '*/*']);
    }
}
