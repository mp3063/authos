<?php

namespace Tests\Integration\Security;

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class WebSessionsEndTest extends IntegrationTestCase
{
    #[Test]
    public function it_ends_the_session_on_a_password_reset(): void
    {
        $user = $this->signedInUser();
        DB::table('password_reset_tokens')->insert([
            'email' => $user->email,
            'token' => Hash::make('plain-reset-token'),
            'created_at' => now(),
        ]);

        $this->postJson('/api/v1/auth/password/reset', [
            'email' => $user->email,
            'token' => 'plain-reset-token',
            'password' => 'Wp3@fY7!hK9#mS5&',
            'password_confirmation' => 'Wp3@fY7!hK9#mS5&',
        ])->assertOk();

        $this->visit('/account/connections')->assertRedirect('/login');
    }

    #[Test]
    public function it_does_not_revive_the_session_after_reactivation(): void
    {
        $user = $this->signedInUser();

        $user->update(['is_active' => false]);
        $user->update(['is_active' => true]);

        $this->visit('/account/connections')->assertRedirect('/login');
        $this->visit('/login')->assertOk();
    }

    #[Test]
    public function it_keeps_a_session_started_after_reactivation(): void
    {
        $user = $this->signedInUser();
        $user->update(['is_active' => false]);
        $user->update(['is_active' => true]);
        $this->visit('/account/connections')->assertRedirect('/login');

        $this->signIn($user);

        $this->visit('/account/connections')->assertOk();
    }

    #[Test]
    public function it_ends_member_sessions_when_the_organization_is_deactivated(): void
    {
        $user = $this->signedInUser();

        $user->organization->update(['is_active' => false]);
        $user->organization->update(['is_active' => true]);

        $this->visit('/account/connections')->assertRedirect('/login');
    }

    #[Test]
    public function it_ends_the_panel_session(): void
    {
        $owner = $this->createUser(['password' => Hash::make('password123')], 'Organization Owner', 'web');
        $this->signIn($owner);
        $this->visit('/admin')->assertOk();

        $owner->update(['is_active' => false]);
        $owner->update(['is_active' => true]);

        $this->visit('/admin')->assertRedirect('/admin/login');
    }

    #[Test]
    public function it_signs_out_a_user_whose_deactivation_has_not_ended_the_session_yet(): void
    {
        $user = $this->signedInUser();
        DB::table('organizations')->where('id', $user->organization_id)->update(['is_active' => false]);

        $this->visit('/account/connections')
            ->assertRedirect('/login')
            ->assertSessionHasErrors(['email' => 'This account has been deactivated.']);
        $this->assertGuest('web');
    }

    #[Test]
    public function it_keeps_the_session_when_another_user_is_deactivated(): void
    {
        $user = $this->signedInUser();
        $other = User::factory()->create(['organization_id' => $user->organization_id]);

        $other->update(['is_active' => false]);

        $this->visit('/account/connections')->assertOk();
    }

    private function signedInUser(): User
    {
        $user = User::factory()->create(['password' => Hash::make('password123')]);
        $this->signIn($user);
        $this->visit('/account/connections')->assertOk();

        return $user;
    }

    private function signIn(User $user): void
    {
        $this->post('/login', ['email' => $user->email, 'password' => 'password123'])->assertSessionHasNoErrors();
        $this->assertAuthenticatedAs($user, 'web');
    }

    private function visit(string $uri): TestResponse
    {
        auth()->forgetGuards();

        return $this->get($uri);
    }
}
