<?php

namespace App\Models\Concerns;

use App\Models\BulkImportJob;
use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Filesystem\FilesystemAdapter;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Storage;

trait OwnsBulkJobFiles
{
    protected static function bootOwnsBulkJobFiles(): void
    {
        static::deleting(function (self $job): void {
            $job->discardFiles();
        });
    }

    public function fileDisk(): FilesystemAdapter
    {
        return $this->type === self::TYPE_IMPORT ? Storage::disk('local') : Storage::disk();
    }

    public function hasUpload(): bool
    {
        return $this->file_path !== null && $this->fileDisk()->exists($this->file_path);
    }

    public function discardUpload(): int
    {
        return $this->type === self::TYPE_IMPORT ? $this->discard('file_path', $this->fileDisk()) : 0;
    }

    public function discardErrorReport(): int
    {
        return $this->discard('error_file_path', Storage::disk());
    }

    public function discardFiles(): int
    {
        return $this->discard('file_path', $this->fileDisk()) + $this->discardErrorReport();
    }

    private function discard(string $column, FilesystemAdapter $disk): int
    {
        $path = $this->getAttribute($column);
        if ($path === null) {
            return 0;
        }

        if (! $disk->delete($path)) {
            Log::warning('A bulk job file could not be deleted', ['job_id' => $this->id, 'path' => $path]);

            return 0;
        }

        $this->update([$column => null]);

        return 1;
    }

    /**
     * @param  Builder<BulkImportJob>  $query
     * @return Builder<BulkImportJob>
     */
    public function scopeWithPurgeableFiles(Builder $query, CarbonInterface $cutoff): Builder
    {
        return $query
            ->whereNotIn('status', [self::STATUS_PENDING, self::STATUS_PROCESSING])
            ->where(fn (Builder $jobs): Builder => $jobs
                ->where(fn (Builder $old): Builder => $old
                    ->where('updated_at', '<', $cutoff)
                    ->where(fn (Builder $files): Builder => $files->whereNotNull('file_path')->orWhereNotNull('error_file_path')))
                ->orWhere(fn (Builder $uploads): Builder => $uploads
                    ->where('type', self::TYPE_IMPORT)
                    ->where('status', '!=', self::STATUS_FAILED)
                    ->whereNotNull('file_path')));
    }
}
