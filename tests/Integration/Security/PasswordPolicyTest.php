<?php

namespace Tests\Integration\Security;

use App\Models\Organization;
use App\Models\User;
use App\Rules\MemberPassword;
use App\Services\BulkUserDataService;
use Illuminate\Contracts\Validation\UncompromisedVerifier;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class PasswordPolicyTest extends IntegrationTestCase
{
    private const string CURRENT = 'Current-Pw-2026!';

    private const string WEAK = 'password123';

    private const string TEN = 'Short-Pw1!';

    private const string SIXTEEN = 'Long-Enough-Pw1!';

    /**
     * @return array<string, array{string}>
     */
    public static function apiEntryPoints(): array
    {
        return [
            'register' => ['register'],
            'reset' => ['reset'],
            'change' => ['change'],
            'create user' => ['createUserThroughTheApi'],
            'update user' => ['updateUser'],
            'import' => ['import'],
        ];
    }

    #[Test]
    #[DataProvider('apiEntryPoints')]
    public function the_policy_of_the_organization_applies(string $entryPoint): void
    {
        $organization = $this->organization(['min_length' => 14]);

        $this->assertFalse($this->{$entryPoint}($organization, self::TEN));
        $this->assertTrue($this->{$entryPoint}($organization, self::SIXTEEN));
    }

    #[Test]
    #[DataProvider('apiEntryPoints')]
    public function no_policy_goes_below_the_rule_of_the_app(string $entryPoint): void
    {
        $organization = $this->organization(['min_length' => 6, 'require_uppercase' => false, 'require_symbols' => false]);

        $this->assertFalse($this->{$entryPoint}($organization, self::WEAK));
        $this->assertTrue($this->{$entryPoint}($organization, self::TEN));
    }

    #[Test]
    public function moving_a_user_with_a_new_password_follows_the_policy_of_the_new_organization(): void
    {
        $user = $this->createUser(['organization_id' => $this->organization([])->id]);
        $strict = $this->organization(['min_length' => 14]);
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());

        $this->putJson("/api/v1/users/{$user->id}", ['organization_id' => $strict->id, 'password' => self::TEN])->assertUnprocessable();
        $this->assertNotSame($strict->id, $user->fresh()->organization_id);
    }

    #[Test]
    public function a_reset_with_a_wrong_token_says_nothing_about_the_policy(): void
    {
        $user = $this->createUser(['organization_id' => $this->organization(['min_length' => 14])->id]);
        $this->resetToken($user);

        foreach ([$user->email, 'nobody@example.com'] as $email) {
            $this->postJson('/api/v1/auth/password/reset', ['email' => $email, 'token' => 'wrong', 'password' => self::TEN, 'password_confirmation' => self::TEN])
                ->assertUnprocessable()
                ->assertExactJson(['message' => 'Invalid or expired password reset token.', 'error' => 'invalid_token']);
        }
    }

    #[Test]
    public function a_reset_refused_by_the_policy_keeps_the_token(): void
    {
        $user = $this->createUser(['organization_id' => $this->organization(['min_length' => 14])->id]);
        $token = $this->resetToken($user);
        $send = fn (string $password) => $this->postJson('/api/v1/auth/password/reset', ['email' => $user->email, 'token' => $token, 'password' => $password, 'password_confirmation' => $password]);

        $send(self::TEN)->assertUnprocessable()->assertJsonValidationErrors('password');
        $send(self::SIXTEEN)->assertOk();
    }

    #[Test]
    #[TestWith([null, 8, null])]
    #[TestWith(['broken', 8, null])]
    #[TestWith([['min_length' => 4], 8, null])]
    #[TestWith([['min_length' => '12', 'max_length' => '64'], 12, 64])]
    #[TestWith([['min_length' => 9999], 128, null])]
    #[TestWith([['min_length' => 'twelve', 'max_length' => 'many'], 8, null])]
    #[TestWith([['min_length' => 12, 'max_length' => 10], 12, null])]
    #[TestWith([['min_length' => ['nested']], 8, null])]
    public function a_stored_policy_is_read_as_lengths_that_can_be_met(mixed $policy, int $min, ?int $max): void
    {
        $organization = new Organization(['settings' => ['password_policy' => $policy]]);

        $this->assertSame($min, MemberPassword::minLength($organization));
        $this->assertSame($max, MemberPassword::maxLength($organization));
    }

    #[Test]
    public function a_password_longer_than_the_policy_allows_is_refused(): void
    {
        $organization = $this->organization(['min_length' => 8, 'max_length' => 12]);

        $this->assertFalse($this->register($organization, self::SIXTEEN));
        $this->assertTrue($this->register($organization, self::TEN));
    }

    #[Test]
    public function an_import_checks_a_password_only_where_it_sets_one(): void
    {
        $organization = $this->organization(['min_length' => 14]);
        $owner = $this->createApiOrganizationOwner(['organization_id' => $organization->id]);
        $member = $this->createUser(['organization_id' => $organization->id, 'name' => 'Old Name'], 'User', 'api');
        $file = UploadedFile::fake()->createWithContent('users.csv', implode("\n", [
            'name,email,password,role,custom_role',
            "New Name,{$member->email},".self::TEN.',User,',
            'Invited,invited@example.com,,,',
            'Created,created@example.com,'.self::SIXTEEN.',,',
        ]));

        $results = app(BulkUserDataService::class)->importUsersExtended($file, $organization, ['default_role' => 'User', 'update_existing' => true, 'send_invitations' => true], $owner);

        $this->assertSame([], $results['failed']);
        $this->assertSame('New Name', $member->fresh()->name);
        $this->assertFalse(Hash::check(self::TEN, $member->fresh()->password));
        $this->assertDatabaseHas('invitations', ['email' => 'invited@example.com', 'organization_id' => $organization->id]);
        $this->assertTrue(User::forEmail('created@example.com')->exists());
    }

    #[Test]
    public function the_breach_check_gives_an_unreachable_service_a_rest(): void
    {
        $verifier = app(UncompromisedVerifier::class);
        $isSafe = fn (string $password): bool => $verifier->verify(['value' => $password, 'threshold' => 0]);
        $suffix = substr(strtoupper(sha1(self::TEN)), 5);
        $reachable = false;
        Exceptions::fake();
        Http::fake(function () use (&$reachable, $suffix) {
            return $reachable ? Http::response("{$suffix}:3") : throw new ConnectionException('timeout');
        });

        $this->assertTrue($isSafe(self::TEN));
        $this->assertTrue($isSafe(self::SIXTEEN));
        Http::assertSentCount(0);
        Exceptions::assertReportedCount(1);

        $reachable = true;
        $this->assertTrue($isSafe(self::TEN));
        $this->travel(61)->seconds();
        $this->assertFalse($isSafe(self::TEN));
        $this->assertTrue($isSafe(self::SIXTEEN));
    }

    /**
     * @param  array<string, mixed>  $policy
     */
    private function organization(array $policy): Organization
    {
        return Organization::factory()->create(['settings' => ['allow_registration' => true, 'password_policy' => $policy]]);
    }

    private function register(Organization $organization, string $password): bool
    {
        $response = $this->postJson('/api/v1/auth/register', [
            'name' => 'New Member',
            'email' => fake()->unique()->safeEmail(),
            'password' => $password,
            'password_confirmation' => $password,
            'terms_accepted' => true,
            'organization_slug' => $organization->slug,
        ]);

        return $this->accepted($response->status(), $response->getContent());
    }

    private function reset(Organization $organization, string $password): bool
    {
        $user = $this->createUser(['organization_id' => $organization->id]);
        $response = $this->postJson('/api/v1/auth/password/reset', [
            'email' => $user->email,
            'token' => $this->resetToken($user),
            'password' => $password,
            'password_confirmation' => $password,
        ]);

        return $this->accepted($response->status(), $response->getContent(), $user, $password);
    }

    private function change(Organization $organization, string $password): bool
    {
        $user = $this->createUser(['organization_id' => $organization->id, 'password' => Hash::make(self::CURRENT)]);
        $this->actingAsApiUserWithToken($user);
        $response = $this->postJson('/api/v1/profile/change-password', [
            'current_password' => self::CURRENT,
            'password' => $password,
            'password_confirmation' => $password,
        ]);

        return $this->accepted($response->status(), $response->getContent(), $user, $password);
    }

    private function createUserThroughTheApi(Organization $organization, string $password): bool
    {
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        $response = $this->postJson('/api/v1/users', [
            'name' => 'Created',
            'email' => fake()->unique()->safeEmail(),
            'password' => $password,
            'organization_id' => $organization->id,
            'roles' => [],
        ]);

        return $this->accepted($response->status(), $response->getContent());
    }

    private function updateUser(Organization $organization, string $password): bool
    {
        $user = $this->createUser(['organization_id' => $organization->id]);
        $this->actingAsApiUserWithToken($this->createApiSuperAdmin());
        $response = $this->putJson("/api/v1/users/{$user->id}", ['password' => $password]);

        return $this->accepted($response->status(), $response->getContent(), $user, $password);
    }

    private function import(Organization $organization, string $password): bool
    {
        $owner = $this->createApiOrganizationOwner(['organization_id' => $organization->id]);
        $email = fake()->unique()->safeEmail();
        $file = UploadedFile::fake()->createWithContent('users.csv', "name,email,password,role\nImported,{$email},{$password},User\n");

        $results = app(BulkUserDataService::class)->importUsersExtended($file, $organization, ['default_role' => 'User'], $owner);

        $this->assertCount(1, [...$results['created'], ...$results['failed']]);

        return User::forEmail($email)->exists();
    }

    private function accepted(int $status, string $content, ?User $user = null, string $password = ''): bool
    {
        if ($status === 422) {
            $this->assertStringContainsString('"password"', $content);
        } else {
            $this->assertContains($status, [200, 201], $content);
        }
        if ($user !== null) {
            $this->assertSame($status !== 422, Hash::check($password, $user->fresh()->password));
        }

        return $status !== 422;
    }

    private function resetToken(User $user): string
    {
        $token = 'reset-token-'.$user->id;
        DB::table('password_reset_tokens')->updateOrInsert(['email' => $user->email], ['token' => Hash::make($token), 'created_at' => now()]);

        return $token;
    }
}
