<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\ApplicationResource\Pages\ViewApplication;
use App\Filament\Resources\ApplicationResource\RelationManagers\UsersRelationManager;
use App\Filament\Resources\UserResource\Pages\EditUser;
use App\Filament\Resources\UserResource\RelationManagers\ApplicationsRelationManager;
use App\Models\Application;
use App\Models\User;
use Illuminate\Support\Str;
use Laravel\Passport\Token;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class DetachRevokesTokensTest extends IntegrationTestCase
{
    private Application $application;

    private User $member;

    private Token $token;

    protected function setUp(): void
    {
        parent::setUp();

        $owner = $this->createUser([], 'Organization Owner', 'web');
        $this->actingAs($owner);
        $this->application = Application::factory()->create(['organization_id' => $owner->organization_id]);
        $this->member = User::factory()->create(['organization_id' => $owner->organization_id]);
        $this->member->applications()->attach($this->application, ['granted_at' => now()]);
        $this->token = Token::forceCreate([
            'id' => Str::random(80),
            'user_id' => $this->member->id,
            'client_id' => $this->application->passport_client_id,
            'scopes' => [],
            'revoked' => false,
            'expires_at' => now()->addHour(),
        ]);
    }

    #[Test]
    public function it_revokes_tokens_when_an_application_is_detached_from_a_user(): void
    {
        Livewire::test(ApplicationsRelationManager::class, ['ownerRecord' => $this->member, 'pageClass' => EditUser::class])
            ->callTableAction('detach', $this->application);

        $this->assertAccessEnded();
    }

    #[Test]
    public function it_revokes_tokens_when_applications_are_detached_in_bulk(): void
    {
        Livewire::test(ApplicationsRelationManager::class, ['ownerRecord' => $this->member, 'pageClass' => EditUser::class])
            ->callTableBulkAction('detach', [$this->application]);

        $this->assertAccessEnded();
    }

    #[Test]
    public function it_revokes_tokens_when_a_user_is_detached_from_an_application(): void
    {
        Livewire::test(UsersRelationManager::class, ['ownerRecord' => $this->application, 'pageClass' => ViewApplication::class])
            ->callTableAction('detach', $this->member);

        $this->assertAccessEnded();
    }

    private function assertAccessEnded(): void
    {
        $this->assertSame(0, $this->member->applications()->count());
        $this->assertNull($this->token->fresh());
    }
}
