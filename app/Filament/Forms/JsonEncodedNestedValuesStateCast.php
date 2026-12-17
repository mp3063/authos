<?php

namespace App\Filament\Forms;

use Filament\Schemas\Components\StateCasts\Contracts\StateCast;

class JsonEncodedNestedValuesStateCast implements StateCast
{
    public function get(mixed $state): mixed
    {
        if (! is_array($state)) {
            return $state;
        }

        return array_map($this->decode(...), $state);
    }

    public function set(mixed $state): mixed
    {
        if (! is_array($state)) {
            return $state;
        }

        return array_map(
            fn (mixed $row): mixed => is_array($row) && is_array($row['value'] ?? null)
                ? [...$row, 'value' => json_encode($row['value'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]
                : $row,
            $state,
        );
    }

    private function decode(mixed $value): mixed
    {
        if (! is_string($value) || ! in_array(substr(ltrim($value), 0, 1), ['{', '['], true)) {
            return $value;
        }

        $decoded = json_decode($value, true);

        return is_array($decoded) ? $decoded : $value;
    }
}
