<?php

namespace Tests\Integration\Organizations;

use App\Models\Application;
use App\Models\User;
use Illuminate\Support\Facades\Storage;
use PhpOffice\PhpSpreadsheet\IOFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class LastLoginTest extends IntegrationTestCase
{
    private User $owner;

    private User $member;

    protected function setUp(): void
    {
        parent::setUp();

        $this->owner = $this->createApiOrganizationOwner(['organization_id' => $this->createOrganization()->id]);
        $this->member = User::factory()->create(['organization_id' => $this->owner->organization_id]);
        foreach (['2026-11-03 10:00:00', '2026-12-01 08:30:00'] as $lastLogin) {
            $application = Application::factory()->create(['organization_id' => $this->owner->organization_id]);
            $this->member->applications()->attach($application->id, ['last_login_at' => $lastLogin, 'granted_at' => now()]);
        }
    }

    #[Test]
    public function the_user_list_shows_the_latest_sign_in(): void
    {
        $users = $this->actingAs($this->owner, 'api')
            ->getJson("/api/v1/organizations/{$this->owner->organization_id}/users")
            ->assertOk()
            ->json('data');

        $this->assertSame(
            [$this->member->id => '2026-12-01T08:30:00.000000Z', $this->owner->id => null],
            collect($users)->sortByDesc('id')->pluck('last_login_at', 'id')->all(),
        );
    }

    #[Test]
    public function a_single_user_shows_the_latest_sign_in(): void
    {
        $this->actingAs($this->owner, 'api')
            ->getJson("/api/v1/users/{$this->member->id}")
            ->assertOk()
            ->assertJsonPath('data.last_login_at', '2026-12-01T08:30:00.000000Z');
    }

    #[Test]
    public function the_user_list_sorts_by_the_latest_sign_in(): void
    {
        $earlier = User::factory()->create(['organization_id' => $this->owner->organization_id]);
        $earlier->applications()->attach(Application::first()->id, ['last_login_at' => '2026-10-01 09:00:00', 'granted_at' => now()]);

        $ids = collect($this->actingAs($this->owner, 'api')
            ->getJson("/api/v1/organizations/{$this->owner->organization_id}/users?sort=last_login_at&order=asc")
            ->assertOk()
            ->json('data'))->pluck('id');

        $this->assertSame([$earlier->id, $this->member->id], $ids->intersect([$earlier->id, $this->member->id])->values()->all());
    }

    #[Test]
    #[DataProvider('formats')]
    public function the_user_export_shows_the_latest_sign_in(string $format): void
    {
        Storage::fake('local');

        $this->actingAs($this->owner, 'api')
            ->postJson("/api/v1/organizations/{$this->owner->organization_id}/bulk/export-users", ['format' => $format])
            ->assertOk();

        [$path] = Storage::disk('local')->files('exports');
        $rows = IOFactory::load(Storage::disk('local')->path($path))->getActiveSheet()->toArray();
        $lastLogins = array_column(array_slice($rows, 1), array_search('Last Login', $rows[0], true), array_search('Email', $rows[0], true));
        $this->assertSame('Never', $lastLogins[$this->owner->email]);
        $this->assertSame('2026-12-01 08:30:00', $lastLogins[$this->member->email]);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function formats(): array
    {
        return ['csv' => ['csv'], 'xlsx' => ['xlsx']];
    }
}
