<?php

namespace App\Exports;

final class SpreadsheetText
{
    /**
     * Keep spreadsheet programs from running user-supplied text as a formula.
     */
    public static function escape(mixed $value): mixed
    {
        return is_string($value) && preg_match('/^[=+\-@\t\r]/', $value) === 1 ? "'".$value : $value;
    }

    /**
     * @param  array<array-key, mixed>  $row
     * @return array<array-key, mixed>
     */
    public static function escapeRow(array $row): array
    {
        return array_map(self::escape(...), $row);
    }
}
