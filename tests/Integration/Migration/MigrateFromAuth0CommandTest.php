<?php

namespace Tests\Integration\Migration;

use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class MigrateFromAuth0CommandTest extends IntegrationTestCase
{
    private const array CREDENTIALS = ['--domain' => 'tenant.auth0.com', '--token' => 'token'];

    protected function setUp(): void
    {
        parent::setUp();

        Http::fake();
    }

    #[Test]
    #[TestWith([false])]
    #[TestWith([true])]
    public function it_refuses_to_run_without_an_organization(bool $dryRun): void
    {
        $this->artisan('migrate:auth0', self::CREDENTIALS + ['--dry-run' => $dryRun])
            ->expectsOutputToContain('The --organization option is required')
            ->assertFailed();

        Http::assertNothingSent();
    }

    #[Test]
    public function it_refuses_an_unknown_organization(): void
    {
        $this->artisan('migrate:auth0', self::CREDENTIALS + ['--organization' => '999999'])
            ->expectsOutputToContain('Organization with ID 999999 not found')
            ->assertFailed();

        Http::assertNothingSent();
    }
}
