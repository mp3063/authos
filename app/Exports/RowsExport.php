<?php

namespace App\Exports;

use Maatwebsite\Excel\Concerns\FromArray;
use Maatwebsite\Excel\Concerns\WithHeadings;
use Maatwebsite\Excel\Concerns\WithStrictNullComparison;

class RowsExport implements FromArray, WithHeadings, WithStrictNullComparison
{
    /**
     * @param  array<int, string>  $headings
     * @param  array<int, array<array-key, mixed>>  $rows
     */
    public function __construct(private array $headings, private array $rows) {}

    /**
     * @return array<int, array<array-key, mixed>>
     */
    public function array(): array
    {
        return array_map(SpreadsheetText::escapeRow(...), $this->rows);
    }

    /**
     * @return array<int, string>
     */
    public function headings(): array
    {
        return $this->headings;
    }
}
