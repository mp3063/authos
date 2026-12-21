<?php

namespace Tests\Integration\Enterprise;

use App\Models\AuditExport;
use App\Models\AuthenticationLog;
use App\Models\User;
use App\Services\AuditExportService;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Storage;
use PhpOffice\PhpSpreadsheet\IOFactory;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class AuditExportContentTest extends IntegrationTestCase
{
    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();

        Storage::fake('local');
        Queue::fake();
        $this->owner = $this->createApiOrganizationOwner();
        AuthenticationLog::query()->delete();
    }

    #[Test]
    #[TestWith(['csv'])]
    #[TestWith(['xlsx'])]
    public function it_exports_logs_with_a_header_and_without_formulas(string $format): void
    {
        $this->log('login_failed', '2026-12-10 12:00:00', '=HYPERLINK("https://evil.example","x")');

        $rows = $this->export(['format' => $format, 'start_date' => '2026-12-01', 'end_date' => '2026-12-31']);

        $this->assertCount(2, $rows);
        $this->assertSame(['id', 'user_id', 'application_id', 'event'], array_slice($rows[0], 0, 4));
        $row = array_combine($rows[0], $rows[1]);
        $this->assertSame('login_failed', $row['event']);
        $this->assertSame('\'=HYPERLINK("https://evil.example","x")', $row['user_agent']);
        $this->assertSame('{"a":1}', $row['details']);
    }

    #[Test]
    public function it_includes_the_end_date_and_only_the_chosen_events(): void
    {
        $this->log('login_failed', '2026-12-10 23:30:00');
        $this->log('login_success', '2026-12-10 08:00:00');
        $this->log('logout', '2026-12-10 09:00:00');
        $this->log('login_failed', '2026-12-11 00:00:00');

        $rows = $this->export([
            'format' => 'csv',
            'start_date' => '2026-12-10',
            'end_date' => '2026-12-10',
            'event_types' => ['login_failed', 'login_success'],
        ]);

        $this->assertSame(['login_failed', 'login_success'], array_column(array_slice($rows, 1), 3));
    }

    private function log(string $event, string $at, string $userAgent = 'Mozilla/5.0'): void
    {
        AuthenticationLog::factory()->create([
            'user_id' => $this->owner->id,
            'event' => $event,
            'user_agent' => $userAgent,
            'details' => ['a' => 1],
            'created_at' => $at,
        ]);
    }

    /**
     * @param  array<string, mixed>  $request
     * @return array<int, array<int, mixed>>
     */
    private function export(array $request): array
    {
        $this->actingAsApiUserWithToken($this->owner, ['enterprise.audit.manage'])
            ->postJson('/api/v1/enterprise/audit/export', $request)
            ->assertCreated();
        $export = AuditExport::sole();

        app(AuditExportService::class)->processExport($export);

        $this->assertSame('completed', $export->fresh()->status);

        return IOFactory::load(Storage::disk('local')->path($export->fresh()->file_path))->getActiveSheet()->toArray(calculateFormulas: false);
    }
}
