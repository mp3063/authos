<?php

namespace Tests\Integration\BulkOperations;

use App\Exports\AuditLogsExport;
use App\Exports\RowsExport;
use App\Exports\UsersExport;
use App\Models\AuthenticationLog;
use App\Models\User;
use App\Services\BulkImport\Parsers\ExcelParser;
use Illuminate\Support\Facades\Storage;
use Maatwebsite\Excel\Facades\Excel;
use PhpOffice\PhpSpreadsheet\Cell\Cell;
use PhpOffice\PhpSpreadsheet\Cell\DataType;
use PhpOffice\PhpSpreadsheet\IOFactory;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class ExcelTextCellsTest extends IntegrationTestCase
{
    #[Test]
    #[TestWith(['rows', '1e5'])]
    #[TestWith(['rows', '#N/A'])]
    #[TestWith(['users', '1e5'])]
    #[TestWith(['users', '#N/A'])]
    #[TestWith(['audit logs', '1e5'])]
    #[TestWith(['audit logs', '#N/A'])]
    #[TestWith(['parser', '1e5'])]
    #[TestWith(['parser', '#N/A'])]
    public function it_keeps_text_as_text_and_numbers_as_numbers(string $writer, string $text): void
    {
        Storage::fake('local');
        $user = User::factory()->create(['name' => $text]);
        $log = AuthenticationLog::factory()->create(['user_id' => $user->id, 'user_agent' => $text]);

        $path = 'text.xlsx';
        match ($writer) {
            'rows' => Excel::store(new RowsExport(['id', 'name'], [[$user->id, $text]]), $path, 'local'),
            'users' => Excel::store(new UsersExport(User::whereKey($user->id)->get()), $path, 'local'),
            'audit logs' => Excel::store(new AuditLogsExport(AuthenticationLog::whereKey($log->id)->get()), $path, 'local'),
            'parser' => $path = app(ExcelParser::class)->generate([['id' => $user->id, 'name' => $text]], $path),
        };

        $cells = [];
        foreach (IOFactory::load(Storage::disk('local')->path($path))->getActiveSheet()->getRowIterator(2, 2) as $row) {
            $cells = iterator_to_array($row->getCellIterator(), false);
        }
        $this->assertSame(DataType::TYPE_NUMERIC, $cells[0]->getDataType());
        $this->assertContains([DataType::TYPE_STRING, $text], array_map(fn (Cell $cell): array => [$cell->getDataType(), $cell->getValue()], $cells));
    }
}
