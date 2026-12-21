<?php

namespace Tests\Feature\Filament;

use App\Filament\Resources\SSOSessionResource\Pages\ViewSSOSession;
use App\Models\Application;
use App\Models\SSOSession;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class SsoSessionViewTest extends IntegrationTestCase
{
    #[Test]
    public function it_hides_upstream_tokens_on_the_sso_session_page(): void
    {
        $organization = $this->createOrganization();
        $owner = $this->createUser(['organization_id' => $organization->id], 'Organization Owner');
        $session = SSOSession::factory()->forUser($owner)->create([
            'application_id' => Application::factory()->create(['organization_id' => $organization->id])->id,
            'metadata' => [
                'browser' => 'Netscape',
                'access_token' => 'plain-access-token',
                'refresh_token' => 'plain-refresh-token',
                'id_token' => 'plain-id-token',
                'upstream_tokens' => 'encrypted-upstream-tokens',
            ],
        ]);
        $this->actingAs($owner);

        Livewire::test(ViewSSOSession::class, ['record' => $session->getRouteKey()])
            ->assertSee('Netscape')
            ->assertDontSee('plain-access-token')
            ->assertDontSee('plain-refresh-token')
            ->assertDontSee('plain-id-token')
            ->assertDontSee('encrypted-upstream-tokens');
    }
}
