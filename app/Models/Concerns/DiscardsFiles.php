<?php

namespace App\Models\Concerns;

use Illuminate\Filesystem\FilesystemAdapter;
use Illuminate\Support\Facades\Log;

trait DiscardsFiles
{
    private function discard(string $column, FilesystemAdapter $disk): int
    {
        $path = $this->getAttribute($column);
        if ($path === null) {
            return 0;
        }

        if (! $disk->delete($path)) {
            Log::warning('An export or import file could not be deleted', [$this->getKeyName() => $this->getKey(), 'table' => $this->getTable(), 'path' => $path]);

            return 0;
        }

        $this->update([$column => null]);

        return 1;
    }
}
