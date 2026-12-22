<?php

namespace App\Services;

use Carbon\CarbonInterface;
use Illuminate\Filesystem\FilesystemAdapter;
use League\Flysystem\StorageAttributes;

class OldFiles
{
    /**
     * @return array<int, string>
     */
    public static function matching(FilesystemAdapter $disk, string $directory, string $pattern, CarbonInterface $cutoff): array
    {
        return $disk->getDriver()->listContents($directory)
            ->filter(fn (StorageAttributes $file): bool => $file->isFile()
                && preg_match($pattern, $file->path()) === 1
                && $file->lastModified() !== null
                && $file->lastModified() < $cutoff->getTimestamp())
            ->map(fn (StorageAttributes $file): string => $file->path())
            ->toArray();
    }
}
