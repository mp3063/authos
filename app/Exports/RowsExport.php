<?php

namespace App\Exports;

use Maatwebsite\Excel\Concerns\FromArray;
use Maatwebsite\Excel\Concerns\WithCustomValueBinder;
use Maatwebsite\Excel\Concerns\WithHeadings;
use Maatwebsite\Excel\Concerns\WithStrictNullComparison;

class RowsExport extends TextValueBinder implements FromArray, WithCustomValueBinder, WithHeadings, WithStrictNullComparison
{
    /**
     * @param  array<int, array-key>  $headings
     * @param  array<int, array<array-key, mixed>>  $rows
     */
    public function __construct(private array $headings, private array $rows) {}

    /**
     * @param  array<array-key, mixed>  $records  a list of records, or one record
     */
    public static function fromRecords(array $records): self
    {
        $rows = array_map(
            fn (mixed $record): array => is_array($record) ? self::flatten($record) : [$record],
            array_is_list($records) ? $records : [$records],
        );

        return new self(array_keys($rows[0] ?? []), $rows);
    }

    /**
     * @return array<int, array<array-key, mixed>>
     */
    public function array(): array
    {
        return array_map(SpreadsheetText::escapeRow(...), $this->rows);
    }

    /**
     * @return array<int, array-key>
     */
    public function headings(): array
    {
        return $this->headings;
    }

    /**
     * @param  array<array-key, mixed>  $record
     * @return array<array-key, mixed>
     */
    private static function flatten(array $record, string $prefix = ''): array
    {
        $flat = [];

        foreach ($record as $key => $value) {
            $name = $prefix === '' ? $key : "{$prefix}.{$key}";

            if (is_array($value) && $value !== [] && ! array_is_list($value)) {
                $flat = array_merge($flat, self::flatten($value, (string) $name));
            } else {
                $flat[$name] = is_array($value) ? json_encode($value) : $value;
            }
        }

        return $flat;
    }
}
