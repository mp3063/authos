<?php

namespace Tests\Integration\Security;

use App\Filament\Pages\Auth\EditProfile;
use App\Models\User;
use App\Services\Auth\WebSignIn;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class PasswordChangeEndsAccessTest extends IntegrationTestCase
{
    private const string NEW_PASSWORD = 'Wp3@fY7!hK9#mS5&';

    #[Test]
    public function it_ends_all_other_access_on_an_api_password_change(): void
    {
        $user = $this->userWithPassword();
        $current = $user->createToken('current');
        $currentToken = $current->token;
        $otherToken = $user->createToken('other')->token;

        $this->withToken($current->accessToken)->postJson('/api/v1/profile/change-password', [
            'current_password' => 'password123',
            'password' => self::NEW_PASSWORD,
            'password_confirmation' => self::NEW_PASSWORD,
        ])->assertOk();

        $this->assertFalse($currentToken->fresh()->revoked);
        $this->assertNull($otherToken->fresh());
        $this->assertSame(1, $user->fresh()->session_version);
    }

    #[Test]
    public function it_keeps_only_the_current_session_on_a_profile_password_change_in_the_panel(): void
    {
        $owner = $this->createUser(['password' => Hash::make('password123')], 'Organization Owner', 'web');
        $token = $owner->createToken('personal')->token;
        $this->post('/login', ['email' => $owner->email, 'password' => 'password123'])->assertSessionHasNoErrors();
        $this->get('/account/connections')->assertOk();

        Livewire::test(EditProfile::class)
            ->fillForm(['password' => self::NEW_PASSWORD, 'passwordConfirmation' => self::NEW_PASSWORD, 'currentPassword' => 'password123'])
            ->call('save')
            ->assertHasNoFormErrors();

        $this->assertTrue(Hash::check(self::NEW_PASSWORD, $owner->fresh()->password));
        $this->assertTrue($token->fresh()->revoked);
        $this->assertSame(1, $owner->fresh()->session_version);
        auth()->forgetGuards();
        $this->get('/account/connections')->assertOk();
        session()->put(WebSignIn::SESSION_VERSION_KEY, 0);
        auth()->forgetGuards();
        $this->get('/account/connections')->assertRedirect('/login');
    }

    #[Test]
    public function it_keeps_the_current_session_when_sessions_are_in_the_database(): void
    {
        config(['session.driver' => 'database']);
        app()->forgetInstance('session.store');
        app('session')->forgetDrivers();
        Route::middleware('web')->post('/_test/own-password', function () {
            auth('web')->user()->update(['password' => Hash::make(self::NEW_PASSWORD)]);
        });
        $user = $this->userWithPassword();
        DB::table('sessions')->insert(['id' => Str::random(40), 'user_id' => $user->id, 'payload' => '', 'last_activity' => now()->timestamp]);
        $current = $this->post('/login', ['email' => $user->email, 'password' => 'password123'])->getCookie(config('session.cookie'))->getValue();
        $this->assertSame(2, DB::table('sessions')->where('user_id', $user->id)->count());

        $this->freshRequest($current)->post('/_test/own-password')->assertOk();

        $this->assertSame([$current], DB::table('sessions')->where('user_id', $user->id)->pluck('id')->all());
        $this->freshRequest($current)->get('/account/connections')->assertOk();
    }

    private function freshRequest(string $sessionId): static
    {
        auth()->forgetGuards();
        app('session')->forgetDrivers();
        app()->forgetInstance('session.store');

        return $this->withCookie(config('session.cookie'), $sessionId);
    }

    #[Test]
    public function it_ends_all_access_when_an_admin_sets_a_new_password(): void
    {
        $user = $this->userWithPassword();
        $token = $user->createToken('personal')->token;
        $admin = $this->createSuperAdmin();
        $adminToken = $admin->createToken('admin');

        $this->withToken($adminToken->accessToken)
            ->putJson("/api/v1/users/{$user->id}", ['password' => self::NEW_PASSWORD, 'password_confirmation' => self::NEW_PASSWORD])
            ->assertOk();

        $this->assertTrue(Hash::check(self::NEW_PASSWORD, $user->fresh()->password));
        $this->assertTrue($token->fresh()->revoked);
        $this->assertSame(1, $user->fresh()->session_version);
        $this->assertFalse($adminToken->token->fresh()->revoked);
        $this->assertSame(0, $admin->fresh()->session_version);
    }

    #[Test]
    public function it_keeps_access_when_sign_in_only_rehashes_the_password(): void
    {
        $user = $this->userWithPassword();
        $token = $user->createToken('personal')->token;
        $oldHash = password_hash('password123', PASSWORD_BCRYPT, ['cost' => 5]);
        DB::table('users')->where('id', $user->id)->update(['password' => $oldHash]);

        $this->assertTrue(auth('web')->attempt(['email' => $user->email, 'password' => 'password123']));

        $this->assertNotSame($oldHash, $user->fresh()->password);
        $this->assertFalse($token->fresh()->revoked);
        $this->assertSame(0, $user->fresh()->session_version);
    }

    private function userWithPassword(): User
    {
        return $this->createUser(['password' => Hash::make('password123'), 'is_active' => true], 'User', 'api');
    }
}
