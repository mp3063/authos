<?php

namespace Tests\Integration\Auth;

use App\Filament\Pages\Auth\Register;
use App\Filament\Resources\Invitations\Pages\CreateInvitation;
use App\Filament\Resources\Invitations\Pages\EditInvitation;
use App\Filament\Resources\Invitations\Pages\ListInvitations;
use App\Mail\InvitationAccepted;
use App\Mail\OrganizationInvitation;
use App\Models\CustomRole;
use App\Models\Invitation;
use App\Models\Organization;
use App\Models\User;
use App\Models\UserConsent;
use App\Services\UserRoleService;
use Closure;
use Illuminate\Database\Events\TransactionBeginning;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Mail;
use Illuminate\Testing\TestResponse;
use Livewire\Features\SupportTesting\Testable;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class InvitationSignUpTest extends IntegrationTestCase
{
    private const string EMAIL = 'invited@example.com';

    private const string PASSWORD = 'Str0ng!Passw0rd#2026';

    private Organization $organization;

    private User $admin;

    protected function setUp(): void
    {
        parent::setUp();

        Mail::fake();
        $this->organization = Organization::factory()->create(['name' => 'Alaska Airways', 'slug' => 'alaska']);
        $this->admin = $this->createUser(['organization_id' => $this->organization->id], 'Organization Admin');
    }

    #[Test]
    public function the_link_in_the_mail_makes_a_member_with_the_invited_role(): void
    {
        $this->actingAsApiUserWithToken($this->admin)
            ->postJson("/api/v1/organizations/{$this->organization->id}/invitations", ['email' => self::EMAIL, 'role' => 'User Manager'])
            ->assertCreated();
        $this->app['auth']->forgetGuards();

        $registration = $this->get($this->linkInTheMail())->assertRedirect()->headers->get('Location');
        $this->get($registration)->assertOk()->assertSee('Join Alaska Airways')->assertSee(self::EMAIL);
        parse_str((string) parse_url($registration, PHP_URL_QUERY), $query);

        $this->submit($query)
            ->assertHasNoErrors()
            ->assertNotified('Your account has been created');

        $member = User::where('email', self::EMAIL)->sole();
        $this->assertSame($this->organization->id, $member->organization_id);
        $this->assertNotNull($member->email_verified_at);
        $this->assertSame(['User Manager'], $this->roleNames($member));
        $this->assertDatabaseHas('user_consents', ['user_id' => $member->id, 'consent_type' => UserConsent::TYPE_TERMS]);
        $invitation = Invitation::sole();
        $this->assertSame(['accepted', $member->id], [$invitation->status, $invitation->accepted_by]);
        Mail::assertQueued(InvitationAccepted::class, fn (InvitationAccepted $mail): bool => $mail->hasTo($this->admin->email));
    }

    #[Test]
    public function an_invited_admin_lands_in_the_panel(): void
    {
        $invitation = $this->invite('Organization Admin');

        $this->submit(['invitation' => $invitation->token])->assertHasNoErrors()->assertRedirect('/admin');

        $this->assertAuthenticatedAs(User::where('email', self::EMAIL)->sole());
    }

    #[Test]
    public function an_invitation_makes_a_member_through_the_api(): void
    {
        $invitation = $this->invite('User Manager');

        $this->registerThroughTheApi($invitation->token)
            ->assertCreated()
            ->assertJsonPath('user.organization_id', $this->organization->id);

        $member = User::where('email', self::EMAIL)->sole();
        $this->assertNotNull($member->email_verified_at);
        $this->assertSame(['User Manager'], $this->roleNames($member));
        $this->assertSame('accepted', $invitation->fresh()->status);
    }

    #[Test]
    #[TestWith(['expired'])]
    #[TestWith(['declined'])]
    #[TestWith(['accepted'])]
    #[TestWith(['cancelled'])]
    #[TestWith(['unknown'])]
    #[TestWith(['inactive organization'])]
    #[TestWith(['deactivated inviter'])]
    #[TestWith(['deleted inviter'])]
    #[TestWith(['deleted organization'])]
    public function an_invitation_that_is_over_takes_nobody(string $case): void
    {
        $this->organization->update(['settings' => ['allow_registration' => true]]);
        $invitation = $this->invite('User');
        $token = $case === 'unknown' ? 'nobody' : $invitation->token;
        match ($case) {
            'expired' => $invitation->update(['expires_at' => now()->subMinute()]),
            'declined', 'accepted', 'cancelled' => $invitation->update(['status' => $case]),
            'deactivated inviter' => $this->admin->update(['is_active' => false]),
            'deleted inviter' => $this->admin->delete(),
            'inactive organization' => $this->organization->update(['is_active' => false]),
            'deleted organization' => $this->organization->delete(),
            default => null,
        };

        $this->followingRedirects()->get("/invitations/accept/{$token}")
            ->assertOk()
            ->assertSee('You need an invitation to join')
            ->assertDontSee('Alaska')
            ->assertDontSee(self::EMAIL);
        $this->submit(['invitation' => $token, 'organization' => 'alaska']);
        $this->registerThroughTheApi($token)->assertUnprocessable()->assertJsonValidationErrors('invitation_token');

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
    }

    #[Test]
    public function the_invited_email_cannot_be_replaced(): void
    {
        $invitation = $this->invite('User');

        $this->registerThroughTheApi($invitation->token, ['email' => 'other@example.com'])->assertUnprocessable()->assertJsonValidationErrors('email');
        $this->submit(['invitation' => $invitation->token], ['email' => 'other@example.com'])->assertHasNoErrors();

        $this->assertDatabaseMissing('users', ['email' => 'other@example.com']);
        $this->assertDatabaseHas('users', ['email' => self::EMAIL, 'organization_id' => $this->organization->id]);
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function an_inviter_who_may_no_longer_grant_the_role_brings_nobody_in(bool $api): void
    {
        $invitation = $this->invite('Organization Admin');
        $this->giveOnlyTheRole($this->admin, 'User');

        $api
            ? $this->registerThroughTheApi($invitation->token)->assertUnprocessable()->assertJsonValidationErrors('invitation_token')
            : $this->submit(['invitation' => $invitation->token])->assertHasErrors('data.email');

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
        $this->assertSame('pending', $invitation->fresh()->status);
        $this->assertGuest();
    }

    #[Test]
    public function an_invitation_whose_role_is_gone_gives_the_default_role(): void
    {
        $invitation = $this->invite('Retired Role');

        $this->registerThroughTheApi($invitation->token)->assertCreated();

        $this->assertSame(['User'], $this->roleNames(User::where('email', self::EMAIL)->sole()));
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function an_invitation_used_while_the_account_is_being_made_leaves_no_second_account(bool $api): void
    {
        $invitation = $this->invite('User');
        User::created(fn () => Invitation::whereKey($invitation->id)->update(['status' => 'accepted']));

        $api
            ? $this->registerThroughTheApi($invitation->token)->assertUnprocessable()->assertJsonValidationErrors('invitation_token')
            : $this->submit(['invitation' => $invitation->token])->assertHasErrors('data.email');

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
    }

    #[Test]
    public function a_member_does_not_accept_an_invitation_that_is_cancelled_at_the_same_moment(): void
    {
        $member = $this->createUser(['organization_id' => $this->organization->id, 'email' => self::EMAIL], 'User');
        $invitation = $this->invite('User Manager');
        $this->actingAsApiUserWithToken($member);
        $this->whenTheNextTransactionBegins(fn () => Invitation::whereKey($invitation->id)->update(['status' => 'cancelled']));

        $this->postJson("/api/v1/invitations/{$invitation->token}/accept")->assertStatus(400);

        $this->assertNotSame('accepted', $invitation->fresh()->status);
        $this->assertSame(['User'], $this->roleNames($member));
    }

    #[Test]
    public function a_member_signs_in_and_accepts(): void
    {
        $member = $this->createUser(['organization_id' => $this->organization->id, 'email' => self::EMAIL, 'password' => self::PASSWORD], 'User');
        $invitation = $this->invite('User Manager');
        $link = $invitation->getInvitationUrl();

        $this->get("/admin/register?invitation={$invitation->token}")->assertOk()->assertSee('You already have an account')->assertSee($link)->assertDontSee('I accept the terms of service');
        $this->get($link)->assertRedirect(route('login'));
        $this->post('/login', ['email' => self::EMAIL, 'password' => self::PASSWORD])->assertRedirect($link);
        $this->get($link)->assertRedirect(route('account.connections'))->assertSessionHas('status', 'You have joined Alaska Airways as User Manager.');

        $this->assertSame('accepted', $invitation->fresh()->status);
        $this->assertTrue($member->fresh()->hasOrganizationPermission('users.create'));
    }

    #[Test]
    public function somebody_else_who_is_signed_in_does_not_use_up_the_invitation(): void
    {
        $invitation = $this->invite('User Manager');
        $other = $this->createUser(['organization_id' => $this->organization->id], 'User');

        $this->actingAs($other)->get($invitation->getInvitationUrl())->assertRedirect(route('account.connections'))->assertSessionHasErrors('provider');

        $this->assertSame('pending', $invitation->fresh()->status);
        $this->assertFalse($other->fresh()->hasOrganizationPermission('users.create'));
    }

    #[Test]
    public function an_account_of_another_organization_does_not_move(): void
    {
        $account = $this->createUser(['email' => self::EMAIL], 'User');
        $invitation = $this->invite('User');

        $this->followingRedirects()->get($invitation->getInvitationUrl())->assertOk()->assertSee('cannot join Alaska Airways')->assertDontSee('I accept the terms of service');
        $this->registerThroughTheApi($invitation->token)->assertUnprocessable()->assertJsonValidationErrors('email');

        $this->assertNotSame($this->organization->id, $account->fresh()->organization_id);
        $this->assertSame('pending', $invitation->fresh()->status);
    }

    #[Test]
    public function an_invitation_from_the_panel_is_mailed(): void
    {
        $this->freezeTime();
        $this->actingAs($this->admin);

        Livewire::test(CreateInvitation::class)
            ->fillForm(['email' => self::EMAIL, 'role' => 'User Manager', 'expires_at' => now()->addDays(3)->startOfMinute()])
            ->call('create')
            ->assertHasNoFormErrors();

        $invitation = Invitation::sole();
        $this->assertSame([self::EMAIL, 'User Manager', $this->admin->id, $this->organization->id], [$invitation->email, $invitation->role, $invitation->inviter_id, $invitation->organization_id]);
        $this->assertEquals(now()->addDays(3)->startOfMinute(), $invitation->expires_at);
        $this->assertSame($invitation->getInvitationUrl(), $this->linkInTheMail());
    }

    #[Test]
    #[TestWith(['Organization Owner', self::EMAIL, 'role'])]
    #[TestWith(['Organization Member', 'member@example.com', 'email'])]
    public function the_panel_refuses_the_invitations_the_api_refuses(string $role, string $email, string $field): void
    {
        $this->createUser(['organization_id' => $this->organization->id, 'email' => 'member@example.com']);
        $this->actingAs($this->admin);

        Livewire::test(CreateInvitation::class)
            ->fillForm(['email' => $email, 'role' => $role])
            ->call('create')
            ->assertHasFormErrors([$field]);

        $this->assertDatabaseCount('invitations', 0);
        Mail::assertNothingQueued();
    }

    #[Test]
    public function an_admin_cannot_turn_the_invitation_of_an_owner_into_their_own(): void
    {
        $owner = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        $invitation = $this->invite('User', $owner);
        $this->actingAs($this->admin);

        Livewire::test(EditInvitation::class, ['record' => $invitation->id])
            ->set('data.role', 'Organization Owner')
            ->call('save')
            ->assertHasFormErrors(['role']);
        Livewire::test(EditInvitation::class, ['record' => $invitation->id])
            ->set('data.email', 'mine@example.com')
            ->set('data.role', 'User Manager')
            ->call('save')
            ->assertHasNoFormErrors();

        $this->assertSame([self::EMAIL, 'User Manager'], [$invitation->fresh()->email, $invitation->fresh()->role]);
        $this->assertSame($this->admin->id, $invitation->fresh()->inviter_id);
    }

    #[Test]
    #[TestWith(['deactivated'])]
    #[TestWith(['deleted'])]
    public function a_member_gets_no_role_from_an_inviter_who_is_gone(string $how): void
    {
        $member = $this->createUser(['organization_id' => $this->organization->id, 'email' => self::EMAIL], 'User');
        $invitation = $this->invite('User Manager');
        $this->endInviter($this->admin, $how);

        $this->actingAsApiUserWithToken($member)->postJson("/api/v1/invitations/{$invitation->token}/accept")->assertStatus(400);

        $this->assertSame('pending', $invitation->fresh()->status);
        $this->assertFalse($member->fresh()->hasOrganizationPermission('users.create'));
    }

    #[Test]
    #[TestWith(['edit'])]
    #[TestWith(['view'])]
    public function the_panel_does_not_send_the_token_to_the_browser(string $page): void
    {
        $invitation = $this->invite('User Manager', $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner'));

        $this->actingAs($this->admin)->get("/admin/invitations/{$invitation->id}".($page === 'edit' ? '/edit' : ''))
            ->assertOk()
            ->assertSee(self::EMAIL)
            ->assertDontSee($invitation->token);
    }

    #[Test]
    public function only_the_inviter_reads_the_token(): void
    {
        $owner = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        $invitation = $this->invite('Organization Owner', $owner);
        $url = "/api/v1/organizations/{$this->organization->id}/invitations";

        $this->actingAsApiUserWithToken($this->admin)->getJson($url)->assertOk()
            ->assertJsonPath('data.0.id', $invitation->id)
            ->assertDontSee($invitation->token);
        $this->postJson("{$url}/{$invitation->id}/resend")->assertOk()->assertDontSee($invitation->fresh()->token);

        $this->actingAsApiUserWithToken($owner)->getJson($url)->assertOk()
            ->assertJsonPath('data.0.token', $invitation->fresh()->token)
            ->assertJsonPath('data.0.invitation_url', $invitation->fresh()->getInvitationUrl());
    }

    #[Test]
    public function a_new_role_takes_the_old_link_away(): void
    {
        $manager = $this->createUser(['organization_id' => $this->organization->id], 'User Manager');
        $invitation = $this->invite('User', $manager);
        $oldToken = $invitation->token;
        $this->actingAs($this->admin);

        Livewire::test(EditInvitation::class, ['record' => $invitation->id])
            ->set('data.role', 'Organization Admin')
            ->call('save')
            ->assertHasNoFormErrors();
        $this->app['auth']->forgetGuards();

        $this->registerThroughTheApi($oldToken)->assertUnprocessable()->assertJsonValidationErrors('invitation_token');
        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
        $this->assertSame($invitation->fresh()->getInvitationUrl(), $this->linkInTheMail());
        $this->registerThroughTheApi($invitation->fresh()->token)->assertCreated();
        $this->assertSame(['Organization Admin'], $this->roleNames(User::where('email', self::EMAIL)->sole()));
    }

    #[Test]
    public function an_expired_invitation_that_is_extended_later_has_a_new_link_too(): void
    {
        $invitation = $this->invite('User', $this->createUser(['organization_id' => $this->organization->id], 'User Manager'));
        $oldToken = $invitation->token;
        $invitation->update(['expires_at' => now()->subDay()]);
        $this->actingAs($this->admin);

        Livewire::test(EditInvitation::class, ['record' => $invitation->id])->set('data.role', 'Organization Admin')->call('save')->assertHasNoFormErrors();
        Mail::assertNothingOutgoing();
        Livewire::test(EditInvitation::class, ['record' => $invitation->id])->set('data.expires_at', now()->addWeek()->format('Y-m-d H:i:s'))->call('save')->assertHasNoFormErrors();
        $this->app['auth']->forgetGuards();

        $this->assertSame('Organization Admin', $invitation->fresh()->role);
        $this->assertTrue($invitation->fresh()->isPending());
        $this->registerThroughTheApi($oldToken)->assertUnprocessable();
        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
    }

    #[Test]
    #[TestWith(['cancelled'])]
    #[TestWith(['declined'])]
    public function an_invitation_that_was_ended_is_not_resent(string $status): void
    {
        $invitation = $this->invite('User');
        $invitation->update(['status' => $status]);

        $this->actingAsApiUserWithToken($this->admin)
            ->postJson("/api/v1/organizations/{$this->organization->id}/invitations/{$invitation->id}/resend")
            ->assertStatus(400);

        $this->assertSame($invitation->token, $invitation->fresh()->token);
        Mail::assertNothingOutgoing();
    }

    #[Test]
    public function an_expired_invitation_can_be_resent(): void
    {
        $invitation = $this->invite('User');
        $invitation->update(['expires_at' => now()->subDay()]);

        $this->actingAsApiUserWithToken($this->admin)
            ->postJson("/api/v1/organizations/{$this->organization->id}/invitations/{$invitation->id}/resend")
            ->assertOk();

        $this->assertSame($invitation->fresh()->getInvitationUrl(), $this->linkInTheMail());
        $this->assertTrue($invitation->fresh()->isPending());
    }

    #[Test]
    public function a_caller_cannot_make_monitoring_forget_the_address(): void
    {
        $logged = [];
        Event::listen(function (MessageLogged $event) use (&$logged): void {
            $logged[] = $event->context;
        });

        $this->getJson('/api/v1/invitations/invitations?invitation_token=/&page=2');

        $this->assertContains('api/v1/invitations/[REDACTED]', array_column($logged, 'path'));
        $this->assertContains('http://localhost/api/v1/invitations/[REDACTED]?invitation_token=[REDACTED]&page=2', array_column($logged, 'url'));
    }

    #[Test]
    #[TestWith(['deactivated'])]
    #[TestWith(['demoted'])]
    #[TestWith(['deleted'])]
    public function who_resends_vouches_for_an_inviter_who_no_longer_can(string $case): void
    {
        $former = $this->createUser(['organization_id' => $this->organization->id], 'Organization Admin');
        $invitation = $this->invite('User Manager', $former);
        $this->endInviter($former, $case);

        $this->actingAsApiUserWithToken($this->admin)
            ->postJson("/api/v1/organizations/{$this->organization->id}/invitations/{$invitation->id}/resend")
            ->assertOk();
        $this->app['auth']->forgetGuards();

        $this->assertSame($invitation->fresh()->getInvitationUrl(), $this->linkInTheMail());
        $this->registerThroughTheApi($invitation->fresh()->token)->assertCreated();
        $this->assertSame(['User Manager'], $this->roleNames(User::where('email', self::EMAIL)->sole()));
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function an_invitation_that_nobody_vouches_for_is_not_resent(bool $inThePanel): void
    {
        $owner = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        $invitation = $this->invite('Organization Owner', $owner);
        $this->endInviter($owner, 'deactivated');

        if ($inThePanel) {
            $this->actingAs($this->admin);
            Livewire::test(ListInvitations::class)->callTableAction('resend', $invitation)->assertNotified('Invitation not resent');
        } else {
            $this->actingAsApiUserWithToken($this->admin)
                ->postJson("/api/v1/organizations/{$this->organization->id}/invitations/{$invitation->id}/resend")
                ->assertUnprocessable()
                ->assertJsonValidationErrors('role');
        }

        $this->assertSame([$owner->id, $invitation->token], [$invitation->fresh()->inviter_id, $invitation->fresh()->token]);
        Mail::assertNothingOutgoing();
    }

    #[Test]
    public function monitoring_does_not_keep_the_token(): void
    {
        config(['services.google' => ['client_id' => 'id', 'client_secret' => 'secret', 'redirect' => '/callback']]);
        $invitation = $this->invite('User');
        $logged = '';
        Event::listen(function (MessageLogged $event) use (&$logged): void {
            $logged .= json_encode([$event->message, $event->context]);
        });

        $this->getJson("/api/v1/invitations/{$invitation->token}")->assertOk();
        $this->getJson("/api/v1/auth/social/google?invitation_token={$invitation->token}")->assertOk();

        $metrics = json_encode(Cache::get('api_metrics:'.now()->format('Y-m-d').':daily'));
        $this->assertStringContainsString('API Request Started', $logged);
        $this->assertStringContainsString('invitations', $metrics);
        $this->assertStringNotContainsString($invitation->token, $logged.$metrics);
    }

    #[Test]
    #[TestWith(['api'])]
    #[TestWith(['page'])]
    #[TestWith(['member'])]
    public function an_invitation_gives_its_custom_role(string $way): void
    {
        $member = $way === 'member' ? $this->createUser(['organization_id' => $this->organization->id, 'email' => self::EMAIL], 'User') : null;
        $invitation = $member === null ? $this->bulkInvite($this->customRole(['users.update'])) : $this->invite('User Manager');
        $invitation->update(['metadata' => ['custom_role_id' => $this->customRole(['users.update'])->id]]);

        match ($way) {
            'api' => $this->registerThroughTheApi($invitation->token)->assertCreated(),
            'page' => $this->submit(['invitation' => $invitation->token])->assertHasNoErrors(),
            'member' => $this->actingAsApiUserWithToken($member)->postJson("/api/v1/invitations/{$invitation->token}/accept")->assertOk(),
        };

        $member = User::where('email', self::EMAIL)->sole();
        $this->assertSame(['Dispatcher'], $member->customRoles()->pluck('name')->all());
        $this->assertSame($this->admin->id, (int) $member->customRoles()->sole()->pivot->getAttribute('granted_by'));
        $this->assertTrue($member->hasOrganizationPermission('users.update'));
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function a_custom_role_the_inviter_cannot_grant_brings_nobody_in(bool $api): void
    {
        $invitation = $this->invite('User');
        $invitation->update(['metadata' => ['custom_role_id' => $this->customRole(['users.delete'])->id]]);

        $api
            ? $this->registerThroughTheApi($invitation->token)->assertUnprocessable()->assertJsonValidationErrors('invitation_token')
            : $this->submit(['invitation' => $invitation->token])->assertHasErrors('data.email');

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL]);
        $this->assertSame('pending', $invitation->fresh()->status);
    }

    #[Test]
    #[TestWith(['edit'])]
    #[TestWith(['resend'])]
    public function who_takes_an_invitation_over_does_not_vouch_for_its_custom_role(string $way): void
    {
        $inviter = $this->createUser(['organization_id' => $this->organization->id], 'User Manager');
        $invitation = $this->invite('User', $inviter);
        $invitation->update(['metadata' => ['note' => 'kept', 'custom_role_id' => $this->customRole(['applications.read'])->id]]);

        if ($way === 'edit') {
            $this->actingAs($this->admin);
            Livewire::test(EditInvitation::class, ['record' => $invitation->id])
                ->fillForm(['role' => 'User Manager'])->call('save')->assertHasNoFormErrors();
        } else {
            $inviter->update(['is_active' => false]);
            $this->actingAsApiUserWithToken($this->admin)
                ->postJson("/api/v1/organizations/{$this->organization->id}/invitations/{$invitation->id}/resend")->assertOk();
        }
        $this->app['auth']->forgetGuards();

        $invitation->refresh();
        $this->assertSame([$this->admin->id, ['note' => 'kept']], [$invitation->inviter_id, $invitation->metadata]);
        $this->registerThroughTheApi($invitation->token)->assertCreated();
        $this->assertSame(0, User::where('email', self::EMAIL)->sole()->customRoles()->count());
    }

    #[Test]
    #[TestWith(['inactive'])]
    #[TestWith(['deleted'])]
    #[TestWith(['foreign'])]
    #[TestWith(['nonsense'])]
    public function a_custom_role_that_does_not_exist_here_is_left_out(string $case): void
    {
        $role = $this->customRole(['applications.read'], $case === 'foreign' ? Organization::factory()->create() : null);
        $invitation = $this->invite('User');
        $invitation->update(['metadata' => ['custom_role_id' => $case === 'nonsense' ? ['x' => 1] : $role->id]]);
        match ($case) {
            'inactive' => $role->update(['is_active' => false]),
            'deleted' => $role->delete(),
            default => null,
        };

        $this->registerThroughTheApi($invitation->token)->assertCreated();

        $member = User::where('email', self::EMAIL)->sole();
        $this->assertSame(['User'], $this->roleNames($member));
        $this->assertSame(0, $member->customRoles()->count());
    }

    #[Test]
    public function without_an_inviter_the_invitation_names_the_organization(): void
    {
        $invitation = $this->invite('User');
        $this->admin->delete();

        $this->getJson("/api/v1/invitations/{$invitation->token}")->assertOk()->assertJsonPath('invitation.inviter_name', 'Alaska Airways');
        $this->assertStringContainsString('Alaska Airways has invited you', strip_tags((new OrganizationInvitation($invitation->fresh()))->render()));
    }

    #[Test]
    #[TestWith(['cancelled', 'This invitation has been cancelled'])]
    #[TestWith(['declined', 'This invitation has been declined'])]
    #[TestWith(['accepted', 'This invitation has been accepted'])]
    #[TestWith(['expired', 'This invitation has expired'])]
    public function an_invitation_that_is_over_tells_its_real_status(string $status, string $message): void
    {
        $invitation = $this->invite('User');
        $invitation->update($status === 'expired' ? ['expires_at' => now()->subMinute()] : ['status' => $status]);

        $this->getJson("/api/v1/invitations/{$invitation->token}")->assertStatus(400)->assertExactJson(['message' => $message, 'status' => $status]);
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function an_invitation_submitted_twice_at_the_same_time_is_refused_the_second_time(bool $api): void
    {
        $invitation = $this->invite('User');
        $this->whenTheNextTransactionBegins(function () use ($invitation): void {
            User::factory()->create(['email' => self::EMAIL, 'organization_id' => $this->organization->id]);
            Invitation::whereKey($invitation->id)->update(['status' => 'accepted']);
        });

        $api
            ? $this->registerThroughTheApi($invitation->token)->assertUnprocessable()->assertJsonValidationErrors('invitation_token')
            : $this->submit(['invitation' => $invitation->token])->assertHasErrors('data.email')->assertSee('This invitation has already been used');

        $this->assertDatabaseMissing('users', ['email' => self::EMAIL, 'name' => 'New Member']);
        $this->assertGuest();
    }

    #[Test]
    public function the_form_offers_the_roles_the_caller_may_grant_by_their_exact_names(): void
    {
        $this->actingAs($this->admin);
        $options = fn (Testable $page): array => array_keys($page->instance()->form->getComponent('role')->getOptions());

        $create = Livewire::test(CreateInvitation::class)->assertFormSet(['role' => 'User']);

        $this->assertEqualsCanonicalizing(['Application Manager', 'Organization Admin', 'Organization Member', 'User', 'User Manager'], $options($create));

        $this->actingAs($this->createSuperAdmin());
        $create = Livewire::test(CreateInvitation::class)->fillForm(['organization_id' => $this->organization->id]);
        $this->assertEqualsCanonicalizing(array_keys($this->organization->getDefaultRoles()), $options($create));
    }

    #[Test]
    #[TestWith(['user'])]
    #[TestWith(['User'])]
    public function an_invitation_for_an_ordinary_member_can_be_saved_in_the_form(string $stored): void
    {
        $this->actingAs($this->admin);
        $invitation = $this->invite($stored);
        $token = $invitation->token;

        Livewire::test(EditInvitation::class, ['record' => $invitation->id])
            ->assertFormSet(['role' => 'User'])
            ->fillForm(['expires_at' => now()->addDays(20)])
            ->call('save')
            ->assertHasNoFormErrors();

        $this->assertTrue($invitation->fresh()->expires_at->isAfter(now()->addDays(19)));
        $this->assertSame($token, $invitation->fresh()->token);
    }

    #[Test]
    #[TestWith(['Organization Owner'])]
    #[TestWith(['Retired Role'])]
    public function a_role_the_editor_cannot_grant_stays_when_only_the_date_changes(string $stored): void
    {
        $this->actingAs($this->admin);
        $owner = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        $invitation = $this->invite($stored, $owner);

        Livewire::test(EditInvitation::class, ['record' => $invitation->id])
            ->fillForm(['expires_at' => now()->addDays(20)])
            ->call('save')
            ->assertHasNoFormErrors();

        $invitation->refresh();
        $this->assertTrue($invitation->expires_at->isAfter(now()->addDays(19)));
        $this->assertSame([$stored, $owner->id], [$invitation->role, $invitation->inviter_id]);
    }

    /**
     * @param  list<string>  $permissions
     */
    private function customRole(array $permissions, ?Organization $organization = null): CustomRole
    {
        return CustomRole::where('name', 'Dispatcher')->first()
            ?? CustomRole::factory()->forOrganization($organization ?? $this->organization)->create(['name' => 'Dispatcher', 'permissions' => $permissions, 'is_active' => true]);
    }

    private function bulkInvite(CustomRole $role): Invitation
    {
        $this->actingAsApiUserWithToken($this->admin)
            ->postJson("/api/v1/organizations/{$this->organization->id}/bulk/invite-users", ['invitations' => [['email' => self::EMAIL, 'role' => 'User', 'custom_role_id' => $role->id]]])
            ->assertCreated();
        $this->app['auth']->forgetGuards();

        return Invitation::sole();
    }

    private function whenTheNextTransactionBegins(Closure $callback): void
    {
        $waiting = true;
        $level = DB::transactionLevel();
        Event::listen(function (TransactionBeginning $event) use (&$waiting, $level, $callback): void {
            if ($waiting && $event->connection->transactionLevel() > $level) {
                $waiting = false;
                $callback();
            }
        });
    }

    private function endInviter(User $inviter, string $how): void
    {
        match ($how) {
            'deactivated' => $inviter->update(['is_active' => false]),
            'demoted' => $this->giveOnlyTheRole($inviter, 'User'),
            'deleted' => $inviter->delete(),
        };
    }

    private function invite(string $role, ?User $inviter = null): Invitation
    {
        return Invitation::factory()->create([
            'organization_id' => $this->organization->id,
            'inviter_id' => ($inviter ?? $this->admin)->id,
            'email' => self::EMAIL,
            'role' => $role,
        ]);
    }

    private function linkInTheMail(): string
    {
        $mail = Mail::queued(OrganizationInvitation::class)->sole();
        $this->assertTrue($mail->hasTo(self::EMAIL));
        preg_match('~href="([^"]*/invitations/accept/[^"]*)"~', $mail->render(), $matches);

        return $matches[1];
    }

    /**
     * @param  array<string, string>  $query
     * @param  array<string, mixed>  $extra
     */
    private function submit(array $query, array $extra = []): Testable
    {
        $page = Livewire::withQueryParams($query)->test(Register::class);
        $fields = ['name' => 'New Member', 'password' => self::PASSWORD, 'passwordConfirmation' => self::PASSWORD, 'terms_accepted' => true, ...$extra];

        foreach ($fields as $field => $value) {
            $page->set("data.{$field}", $value);
        }

        return $page->call('register');
    }

    /**
     * @param  array<string, mixed>  $extra
     */
    private function registerThroughTheApi(string $token, array $extra = []): TestResponse
    {
        return $this->postJson('/api/v1/auth/register', [
            'name' => 'New Member',
            'email' => self::EMAIL,
            'password' => self::PASSWORD,
            'password_confirmation' => self::PASSWORD,
            'invitation_token' => $token,
            'terms_accepted' => true,
            ...$extra,
        ]);
    }

    /**
     * @return list<string>
     */
    private function roleNames(User $user): array
    {
        return $this->organization->roles()->whereKey(app(UserRoleService::class)->assignedRoleIds($user))->pluck('name')->all();
    }

    private function giveOnlyTheRole(User $user, string $role): void
    {
        $roles = app(UserRoleService::class);
        $roles->assignedRoleIds($user)->each(fn (int $id) => $roles->removeRole($user, (string) $id));
        $roles->assignRole($user, (string) $this->organization->roles()->where('name', $role)->sole()->id);
    }
}
