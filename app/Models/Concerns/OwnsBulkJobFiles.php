<?php

namespace App\Models\Concerns;

use App\Models\BulkImportJob;
use Carbon\CarbonInterface;
use Illuminate\Contracts\Filesystem\Filesystem;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Storage;

trait OwnsBulkJobFiles
{
    protected static function bootOwnsBulkJobFiles(): void
    {
        static::deleting(function (self $job): void {
            if ($job->file_path !== null) {
                $job->fileDisk()->delete($job->file_path);
            }

            if ($job->error_file_path !== null) {
                Storage::delete($job->error_file_path);
            }
        });
    }

    public function fileDisk(): Filesystem
    {
        return $this->type === self::TYPE_IMPORT ? Storage::disk('local') : Storage::disk();
    }

    public function hasUpload(): bool
    {
        return $this->file_path !== null && $this->fileDisk()->exists($this->file_path);
    }

    public function discardUpload(): void
    {
        if ($this->type === self::TYPE_IMPORT) {
            $this->discardFile();
        }
    }

    public function discardErrorReport(): void
    {
        if ($this->error_file_path !== null) {
            Storage::delete($this->error_file_path);
            $this->update(['error_file_path' => null]);
        }
    }

    public function discardFiles(): void
    {
        $this->discardFile();
        $this->discardErrorReport();
    }

    private function discardFile(): void
    {
        if ($this->file_path !== null) {
            $this->fileDisk()->delete($this->file_path);
            $this->update(['file_path' => null]);
        }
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
