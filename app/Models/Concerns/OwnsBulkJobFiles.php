<?php

namespace App\Models\Concerns;

use App\Models\BulkImportJob;
use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Filesystem\FilesystemAdapter;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Storage;

trait OwnsBulkJobFiles
{
    use DiscardsFiles;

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

    public function hasRejectedRows(): bool
    {
        return collect($this->getAttribute('errors'))->contains(fn (mixed $error): bool => is_array($error) && array_key_exists('data', $error));
    }

    public function forgetRejectedRows(): void
    {
        $errors = $this->getAttribute('errors');

        if (is_array($errors)) {
            static::withoutTimestamps(fn (): bool => $this->update(['errors' => array_map(fn (array $error): array => Arr::except($error, ['data']), $errors)]));
        }
    }

    /**
     * @param  Builder<BulkImportJob>  $query
     * @return Builder<BulkImportJob>
     */
    public function scopeWithPurgeableData(Builder $query, CarbonInterface $cutoff): Builder
    {
        return $query
            ->whereNotIn('status', [self::STATUS_PENDING, self::STATUS_PROCESSING])
            ->where(fn (Builder $jobs): Builder => $jobs
                ->where(fn (Builder $old): Builder => $old
                    ->where('updated_at', '<', $cutoff)
                    ->where(fn (Builder $data): Builder => $data
                        ->whereNotNull('file_path')
                        ->orWhereNotNull('error_file_path')
                        ->orWhereRaw('CAST(errors AS TEXT) LIKE ?', ['%"data":%'])))
                ->orWhere(fn (Builder $uploads): Builder => $uploads
                    ->where('type', self::TYPE_IMPORT)
                    ->where('status', '!=', self::STATUS_FAILED)
                    ->whereNotNull('file_path')));
    }
}
