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
            ['name' => '=1+1', 'email' => '@SUM(A1)', 'plain' => 'Ann - Marie', 'count' => -5],
        ], "users.{$format}");

        $rows = IOFactory::load(Storage::path($path))->getActiveSheet()->toArray(calculateFormulas: false);
        $this->assertSame(["'=1+1", "'@SUM(A1)", 'Ann - Marie', '-5'], $rows[1]);
    }
}
