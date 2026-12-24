<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\UserResource\Pages\CreateUser;
use App\Filament\Resources\UserResource\Pages\EditUser;
use App\Filament\Resources\UserResource\Pages\ListUsers;
use App\Filament\Resources\UserResource\Pages\ViewUser;
use App\Filament\Resources\UserResource\RelationManagers\ApplicationsRelationManager;
use App\Models\Application;
use App\Models\Organization;
use App\Models\User;
use Illuminate\Support\Arr;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Feature\Filament\Concerns\CallsHiddenActions;
use Tests\Integration\IntegrationTestCase;

class UserActionAuthorizationTest extends IntegrationTestCase
{
    use CallsHiddenActions;

    private const array MFA_COLUMNS = ['mfa_methods', 'two_factor_confirmed_at', 'two_factor_recovery_codes', 'two_factor_secret'];

    private Organization $organization;

    private User $member;

    private User $target;

    protected function setUp(): void
    {
        parent::setUp();

        $this->organization = $this->createOrganization();
        $this->member = $this->createUser(['organization_id' => $this->organization->id], 'Auditor');
        $this->target = $this->createUser([
            'organization_id' => $this->organization->id,
            'mfa_methods' => ['totp'],
            'email_verified_at' => null,
        ], 'User');
        $this->actingAs($this->member);
    }

    #[Test]
    public function it_hides_and_forbids_reset_mfa_for_a_role_without_the_permission(): void
    {
        $list = Livewire::test(ListUsers::class)->assertTableActionHidden('reset_mfa', $this->target);
        $this->forceTableAction($list, 'reset_mfa', $this->target);

        $view = Livewire::test(ViewUser::class, ['record' => $this->target->getRouteKey()])->assertActionHidden('reset_mfa');
        $this->forcePageAction($view, 'reset_mfa');

        $this->assertNotEmpty($this->target->fresh()->mfa_methods);
    }

    #[Test]
    public function it_hides_and_forbids_force_verify_email_for_a_role_without_the_permission(): void
    {
        $list = Livewire::test(ListUsers::class)->assertTableActionHidden('force_verify_email', $this->target);
        $this->forceTableAction($list, 'force_verify_email', $this->target);

        $this->assertNull($this->target->fresh()->email_verified_at);
    }

    #[Test]
    public function it_forbids_verify_emails_for_a_role_without_the_permission(): void
    {
        Livewire::test(ListUsers::class)
            ->callTableBulkAction('verify_emails', [$this->target]);

        $this->assertNull($this->target->fresh()->email_verified_at);
    }

    #[Test]
    public function it_forbids_bulk_reset_mfa_for_a_role_without_the_permission(): void
    {
        Livewire::test(ListUsers::class)
            ->callTableBulkAction('reset_mfa', [$this->target]);

        $this->assertNotEmpty($this->target->fresh()->mfa_methods);
    }

    #[Test]
    public function it_hides_bulk_delete_for_a_role_without_the_permission(): void
    {
        Livewire::test(ListUsers::class)
            ->assertTableBulkActionHidden('delete');
    }

    #[Test]
    public function an_owner_bulk_deleting_themselves_and_a_peer_only_deletes_the_peer(): void
    {
        $owner = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        $peer = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        $this->actingAs($owner);

        Livewire::test(ListUsers::class)
            ->callTableBulkAction('delete', [$owner, $peer]);

        $this->assertNotNull(User::find($owner->id));
        $this->assertNull(User::find($peer->id));
    }

    #[Test]
    public function an_owner_can_run_user_actions(): void
    {
        $owner = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        $this->actingAs($owner);

        Livewire::test(ListUsers::class)
            ->assertTableActionVisible('reset_mfa', $this->target)
            ->callTableAction('reset_mfa', $this->target)
            ->callTableAction('force_verify_email', $this->target);

        $this->assertEmpty($this->target->fresh()->mfa_methods);
        $this->assertNotNull($this->target->fresh()->email_verified_at);
    }

    #[Test]
    public function it_hides_and_forbids_reset_mfa_on_oneself_for_a_role_without_the_permission(): void
    {
        $this->member->forceFill(['mfa_methods' => ['totp']])->save();

        $list = Livewire::test(ListUsers::class)->assertTableActionHidden('reset_mfa', $this->member);
        $this->forceTableAction($list, 'reset_mfa', $this->member);

        $view = Livewire::test(ViewUser::class, ['record' => $this->member->getRouteKey()])->assertActionHidden('reset_mfa');
        $this->forcePageAction($view, 'reset_mfa');

        Livewire::test(ListUsers::class)->callTableBulkAction('reset_mfa', [$this->member]);

        $this->assertNotEmpty($this->member->fresh()->mfa_methods);
    }

    #[Test]
    public function it_hides_and_forbids_force_verify_email_on_oneself_for_a_role_without_the_permission(): void
    {
        $this->member->forceFill(['email_verified_at' => null])->save();

        $list = Livewire::test(ListUsers::class)->assertTableActionHidden('force_verify_email', $this->member);
        $this->forceTableAction($list, 'force_verify_email', $this->member);
        Livewire::test(ListUsers::class)->callTableBulkAction('verify_emails', [$this->member]);

        $this->assertNull($this->member->fresh()->email_verified_at);
    }

    #[Test]
    public function an_owner_cannot_reset_their_own_credentials_but_can_reset_a_peers(): void
    {
        $owner = $this->createUser(['organization_id' => $this->organization->id, 'mfa_methods' => ['totp']], 'Organization Owner');
        $peer = $this->createUser(['organization_id' => $this->organization->id, 'mfa_methods' => ['totp']], 'Organization Owner');
        $this->actingAs($owner);

        Livewire::test(ListUsers::class)
            ->assertTableActionHidden('reset_mfa', $owner)
            ->assertTableActionVisible('reset_mfa', $peer)
            ->callTableBulkAction('reset_mfa', [$owner, $peer]);

        $this->assertNotEmpty($owner->fresh()->mfa_methods);
        $this->assertEmpty($peer->fresh()->mfa_methods);
    }

    #[Test]
    public function the_user_form_shows_mfa_without_changing_it(): void
    {
        $mfa = Arr::only(User::factory()->withMfa()->raw(), self::MFA_COLUMNS);
        $owner = $this->createUser(['organization_id' => $this->organization->id, ...$mfa], 'Organization Owner');
        $peer = $this->createUser(['organization_id' => $this->organization->id, ...$mfa], 'User');
        $this->actingAs($owner);

        foreach ([$owner, $peer] as $user) {
            $stored = $user->fresh()->only(self::MFA_COLUMNS);

            Livewire::test(EditUser::class, ['record' => $user->getRouteKey()])
                ->assertFormFieldDisabled('mfa_methods')
                ->assertFormFieldDisabled('two_factor_confirmed_at')
                ->set('data.name', 'Renamed')
                ->set('data.mfa_methods', [])
                ->set('data.two_factor_confirmed_at', null)
                ->call('save')
                ->assertHasNoFormErrors();

            $this->assertSame('Renamed', $user->fresh()->name);
            $this->assertEquals($stored, $user->fresh()->only(self::MFA_COLUMNS));
        }
    }

    #[Test]
    public function the_user_form_gives_no_mfa_to_a_user_without_it(): void
    {
        $this->actingAs($this->createSuperAdmin());

        Livewire::test(EditUser::class, ['record' => $this->member->getRouteKey()])
            ->set('data.mfa_methods', ['totp'])
            ->set('data.two_factor_confirmed_at', now()->toDateTimeString())
            ->call('save')
            ->assertHasNoFormErrors();
        Livewire::test(CreateUser::class)
            ->assertFormFieldHidden('mfa_methods')
            ->assertFormFieldHidden('two_factor_confirmed_at')
            ->fillForm(['name' => 'New', 'email' => 'new@example.com', 'password' => 'Correct-Horse-1', 'organization_id' => $this->organization->id])
            ->set('data.mfa_methods', ['totp'])
            ->set('data.two_factor_confirmed_at', now()->toDateTimeString())
            ->call('create')
            ->assertHasNoFormErrors();

        foreach ([$this->member->fresh(), User::firstWhere('email', 'new@example.com')] as $user) {
            $this->assertNull($user->mfa_methods);
            $this->assertNull($user->two_factor_confirmed_at);
        }
    }

    #[Test]
    public function resetting_mfa_clears_every_mfa_column(): void
    {
        $owner = $this->createUser(['organization_id' => $this->organization->id], 'Organization Owner');
        [$fromList, $fromPage, $inBulk] = User::factory()->count(3)->withMfa()->create(['organization_id' => $this->organization->id]);
        $this->actingAs($owner);

        Livewire::test(ListUsers::class)->callTableAction('reset_mfa', $fromList)->callTableBulkAction('reset_mfa', [$inBulk]);
        Livewire::test(ViewUser::class, ['record' => $fromPage->getRouteKey()])->callAction('reset_mfa');

        foreach ([$fromList, $fromPage, $inBulk] as $user) {
            $this->assertSame([], array_filter($user->fresh()->only(self::MFA_COLUMNS)));
        }
    }

    #[Test]
    public function it_hides_and_forbids_attach_and_detach_applications_for_a_role_without_the_permission(): void
    {
        $application = Application::factory()->create(['organization_id' => $this->organization->id]);
        $this->target->applications()->attach($application->id);

        $component = Livewire::test(ApplicationsRelationManager::class, ['ownerRecord' => $this->target, 'pageClass' => ViewUser::class])
            ->assertTableActionHidden('attach')
            ->assertTableActionHidden('detach', $application)
            ->assertTableBulkActionHidden('detach');
        $this->forceTableAction($component, 'detach', $application);

        $this->assertTrue($this->target->applications()->whereKey($application->id)->exists());
    }
}
