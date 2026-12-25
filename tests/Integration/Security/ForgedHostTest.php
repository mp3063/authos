<?php

namespace Tests\Integration\Security;

use App\Models\Invitation;
use App\Models\User;
use App\Notifications\PasswordResetNotification;
use Filament\Auth\Notifications\ResetPassword;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class ForgedHostTest extends IntegrationTestCase
{
    private const string APP_URL = 'https://auth.example.com';

    private User $admin;

    protected function setUp(): void
    {
        parent::setUp();

        config(['app.url' => self::APP_URL, 'trustedproxy.proxies' => '*']);
        $this->admin = $this->createSuperAdmin(['email' => 'victim@example.com']);
    }

    #[Test]
    #[TestWith(['http://evil.example', []])]
    #[TestWith(['http://localhost', ['X-Forwarded-Host' => 'evil.example']])]
    #[TestWith(['http://localhost', [], 'https://Auth.example.com:443/'])]
    public function the_reset_link_of_the_panel_leads_to_this_application(string $origin, array $headers, string $appUrl = self::APP_URL): void
    {
        config(['app.url' => $appUrl]);
        Notification::fake();
        $page = $this->get("{$origin}/admin/password-reset/request", $headers)->assertOk()->getContent();

        $this->postJson($origin.app('livewire')->getUpdateUri(), ['components' => [[
            'snapshot' => $this->snapshotOfTheForm($page),
            'updates' => ['data.email' => $this->admin->email],
            'calls' => [['path' => '', 'method' => 'request', 'params' => []]],
        ]]], ['X-Livewire' => '1', ...$headers])->assertOk();

        $link = Notification::sent($this->admin, ResetPassword::class)->sole()->url;
        $this->assertStringStartsWith(self::APP_URL.'/admin/password-reset/reset?', $link);
        $this->get($link)->assertOk();
    }

    #[Test]
    #[TestWith([true])]
    #[TestWith([false])]
    public function the_other_links_with_a_token_lead_to_this_application(bool $opensThePanel): void
    {
        $user = $opensThePanel ? $this->admin : User::factory()->create();
        $invitation = Invitation::factory()->create(['inviter_id' => $this->admin->id]);
        config(['auth.password_reset_url' => self::APP_URL.'/reset-password']);
        Route::get('/link-probe', fn () => [
            (new PasswordResetNotification('token'))->toMail($user)->actionUrl,
            $invitation->getInvitationUrl(),
            url('/afterwards'),
        ]);

        [$reset, $invite, $afterwards] = $this->get('http://evil.example/link-probe', ['X-Forwarded-Host' => 'evil.example'])->assertOk()->json();

        $this->assertStringStartsWith(self::APP_URL.($opensThePanel ? '/admin/password-reset/reset?' : '/reset-password?'), $reset);
        $this->assertSame(self::APP_URL."/invitations/accept/{$invitation->token}", $invite);
        $this->assertSame('http://evil.example/afterwards', $afterwards);
    }

    private function snapshotOfTheForm(string $page): string
    {
        preg_match_all('/wire:snapshot="([^"]*)"/', $page, $matches);

        return collect($matches[1])->map(fn (string $snapshot): string => html_entity_decode($snapshot, ENT_QUOTES))
            ->sole(fn (string $snapshot): bool => str_contains($snapshot, '"email"'));
    }
}
