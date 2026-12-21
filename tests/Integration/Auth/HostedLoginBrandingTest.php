<?php

namespace Tests\Integration\Auth;

use App\Models\Application;
use App\Models\Organization;
use App\Models\OrganizationBranding;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class HostedLoginBrandingTest extends IntegrationTestCase
{
    #[Test]
    public function it_shows_the_organization_logo_and_color_for_that_applications_login(): void
    {
        $application = $this->brandedApplication(['primary_color' => '#12ab34', 'logo_path' => 'branding/logos/acme.png'], 'Acme Corp');

        $response = $this->get('/login?client_id='.$application->client_id);

        $response->assertOk()
            ->assertSee('--brand-primary: #12ab34', false)
            ->assertSee('bg-[var(--brand-primary,#4f46e5)]', false)
            ->assertSee('storage/branding/logos/acme.png', false)
            ->assertSee('Acme Corp');
    }

    #[Test]
    public function it_brands_the_login_a_guest_was_sent_to_from_authorize(): void
    {
        $application = $this->brandedApplication(['primary_color' => '#12ab34'], 'Acme Corp', [
            'redirect_uris' => ['https://app.example.com/callback'],
            'allowed_grant_types' => ['authorization_code', 'refresh_token'],
        ]);

        $this->get('/oauth/authorize?'.http_build_query([
            'client_id' => $application->client_id,
            'code_challenge' => $this->generatePkceChallenge()['challenge'],
            'code_challenge_method' => 'S256',
            'redirect_uri' => 'https://app.example.com/callback',
            'response_type' => 'code',
            'scope' => 'openid',
        ]))->assertRedirect(route('login'));

        $this->get('/login')->assertOk()->assertSee('--brand-primary: #12ab34', false);
    }

    #[Test]
    public function it_shows_the_default_look_without_a_client(): void
    {
        $this->get('/login')
            ->assertOk()
            ->assertDontSee('--brand-primary:', false)
            ->assertSee(config('app.name'));
    }

    #[Test]
    public function it_ignores_an_unknown_client_id(): void
    {
        $this->get('/login?client_id='.Str::uuid())->assertOk()->assertDontSee('--brand-primary:', false);

        $queries = [];
        DB::listen(function ($query) use (&$queries) {
            $queries[] = $query->sql;
        });

        $this->get('/login?client_id=not-a-uuid')->assertOk()->assertDontSee('--brand-primary:', false);

        $this->assertEmpty(array_filter($queries, fn ($sql) => str_contains($sql, 'oauth_clients')));
    }

    #[Test]
    public function it_ignores_an_inactive_application(): void
    {
        $application = $this->brandedApplication(['primary_color' => '#12ab34'], 'Acme Corp', ['is_active' => false]);

        $this->get('/login?client_id='.$application->client_id)->assertOk()->assertDontSee('--brand-primary:', false);
    }

    #[Test]
    public function it_does_not_render_custom_css(): void
    {
        $application = $this->brandedApplication([
            'custom_css' => 'input[name=_token][value^="a"]{background:url(https://evil.example/a)}.plain-rule{color:red}',
        ]);

        $this->get('/login?client_id='.$application->client_id)
            ->assertOk()
            ->assertDontSee('evil.example', false)
            ->assertDontSee('plain-rule', false)
            ->assertDontSee('value^=', false);
    }

    #[Test]
    public function it_refuses_a_primary_color_that_is_not_a_hex_color(): void
    {
        $application = $this->brandedApplication(['primary_color' => 'red;}</style><script>alert(1)</script>']);

        $this->get('/login?client_id='.$application->client_id)
            ->assertOk()
            ->assertDontSee('--brand-primary:', false)
            ->assertDontSee('<script>alert(1)', false);
    }

    #[Test]
    public function it_allows_the_inline_branding_style_through_the_content_security_policy(): void
    {
        $application = $this->brandedApplication(['primary_color' => '#12ab34']);

        $response = $this->get('/login?client_id='.$application->client_id);

        preg_match("/style-src [^;]*'nonce-([^']+)'/", $response->headers->get('Content-Security-Policy'), $matches);
        $this->assertNotEmpty($matches);
        $response->assertSee('<style nonce="'.$matches[1].'">', false);
    }

    #[Test]
    public function it_keeps_the_style_nonce_valid_on_the_access_denied_page(): void
    {
        $application = $this->brandedApplication(['primary_color' => '#12ab34'], 'Acme Corp');
        $user = User::factory()->create();

        $response = $this->actingAs($user, 'web')->get('/oauth/authorize?'.http_build_query([
            'client_id' => $application->client_id,
            'code_challenge' => $this->generatePkceChallenge()['challenge'],
            'code_challenge_method' => 'S256',
            'redirect_uri' => 'https://app.example.com/callback',
            'response_type' => 'code',
            'scope' => 'openid',
        ]));

        $response->assertForbidden()->assertViewIs('oauth.access-denied')->assertSee('--brand-primary: #12ab34', false);
        preg_match("/style-src [^;]*'nonce-([^']+)'/", $response->headers->get('Content-Security-Policy'), $matches);
        $this->assertNotEmpty($matches);
        $response->assertSee('<style nonce="'.$matches[1].'">', false);
    }

    #[Test]
    public function it_brands_the_consent_screen(): void
    {
        $application = $this->brandedApplication(['primary_color' => '#12ab34'], 'Acme Corp', [
            'redirect_uris' => ['https://app.example.com/callback'],
            'allowed_grant_types' => ['authorization_code', 'refresh_token'],
        ]);
        $user = User::factory()->create(['organization_id' => $application->organization_id]);
        $user->applications()->attach($application->id, ['granted_at' => now()]);

        $response = $this->actingAs($user, 'web')->get('/oauth/authorize?'.http_build_query([
            'client_id' => $application->client_id,
            'code_challenge' => $this->generatePkceChallenge()['challenge'],
            'code_challenge_method' => 'S256',
            'redirect_uri' => 'https://app.example.com/callback',
            'response_type' => 'code',
            'scope' => 'openid',
        ]));

        $response->assertOk()->assertSee('--brand-primary: #12ab34', false);
        $this->assertMatchesRegularExpression('/<button type="submit" class="[^"]*bg-\[var\(--brand-primary,#4f46e5\)\][^"]*">\s*Authorize/', $response->getContent());
    }

    private function brandedApplication(array $branding, string $name = 'Org', array $application = []): Application
    {
        $organization = Organization::factory()->create(['name' => $name]);
        OrganizationBranding::factory()->create(['organization_id' => $organization->id, ...$branding]);

        return Application::factory()->create(['organization_id' => $organization->id, ...$application]);
    }
}
