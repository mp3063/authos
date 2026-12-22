<?php

namespace App\Filament\Concerns;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Str;

trait DeletesReplacedUploads
{
    /**
     * @return array<string, string> directory on the public disk by column
     */
    abstract protected function uploadDirectories(): array;

    protected function handleRecordUpdate(Model $record, array $data): Model
    {
        $previous = $record->only(array_keys($this->uploadDirectories()));
        $updated = parent::handleRecordUpdate($record, $data);

        foreach ($this->uploadDirectories() as $column => $directory) {
            $path = (string) $previous[$column];

            if ($path !== $updated->getAttribute($column) && Str::startsWith($path, $directory.'/')) {
                Storage::disk('public')->delete($path);
            }
        }

        return $updated;
    }
}
