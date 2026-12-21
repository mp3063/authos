<?php

namespace Tests\Integration\BulkOperations;

use App\Services\BulkImport\BulkImportService;
use Illuminate\Support\Facades\Storage;
use PhpOffice\PhpSpreadsheet\IOFactory;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\TestCase;

class ExportFormulaTest extends TestCase
{
    #[Test]
    #[TestWith(['csv'])]
    #[TestWith(['xlsx'])]
    public function it_writes_user_text_as_text(string $format): void
    {
        Storage::fake();

        $path = app(BulkImportService::class)->getParser($format)->generate([
            ['name' => 'a\\",=1+1,"', 'email' => 'b', 'plain' => 'c', 'count' => 1],
            ['name' => '=1+1', 'email' => '@SUM(A1)', 'plain' => 'Ann - Marie', 'count' => -5],
        ], "users.{$format}");

        $rows = $format === 'csv'
            ? array_map(fn (string $line): array => str_getcsv($line, escape: ''), explode("\n", trim(Storage::get($path))))
            : IOFactory::load(Storage::path($path))->getActiveSheet()->toArray(calculateFormulas: false);
        $this->assertSame(["'=1+1", "'@SUM(A1)", 'Ann - Marie', '-5'], $rows[2]);
        $this->assertSame(['a\\",=1+1,"', 'b', 'c', '1'], $rows[1]);
    }
}
