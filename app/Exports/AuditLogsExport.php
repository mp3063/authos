<?php

namespace App\Exports;

use App\Models\AuthenticationLog;
use Illuminate\Support\Collection;
use Maatwebsite\Excel\Concerns\FromCollection;
use Maatwebsite\Excel\Concerns\WithCustomValueBinder;
use Maatwebsite\Excel\Concerns\WithHeadings;
use Maatwebsite\Excel\Concerns\WithMapping;

class AuditLogsExport extends TextValueBinder implements FromCollection, WithCustomValueBinder, WithHeadings, WithMapping
{
    private const array COLUMNS = ['id', 'user_id', 'application_id', 'event', 'success', 'ip_address', 'user_agent', 'details', 'metadata', 'created_at', 'updated_at', 'user_name', 'user_email'];

    public function __construct(private Collection $logs) {}

    public function collection(): Collection
    {
        return $this->logs;
    }

    /**
     * @return array<int, string>
     */
    public function headings(): array
    {
        return self::COLUMNS;
    }

    /**
     * @param  AuthenticationLog  $row
     * @return array<int, mixed>
     */
    public function map($row): array
    {
        $values = $row->toArray();

        return SpreadsheetText::escapeRow(array_map(
            fn (string $column): mixed => in_array($column, ['details', 'metadata'], true) && $values[$column] !== null ? json_encode($values[$column]) : $values[$column] ?? null,
            self::COLUMNS,
        ));
    }
}
