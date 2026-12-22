<?php

namespace App\Models\Concerns;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;

trait TracksBulkJobStatus
{
    /**
     * Mark the job as processing
     */
    public function markAsProcessing(): bool
    {
        return $this->transition([
            'status' => self::STATUS_PROCESSING,
            'started_at' => now(),
        ]);
    }

    /**
     * Update progress statistics
     */
    public function updateProgress(array $stats): void
    {
        $this->update($stats);
    }

    /**
     * Mark the job as completed
     */
    public function markAsCompleted(): bool
    {
        return $this->transition([
            'status' => self::STATUS_COMPLETED,
            'completed_at' => now(),
            'processing_time' => $this->processingTime(),
        ]);
    }

    /**
     * Mark the job as failed
     */
    public function markAsFailed(?string $error = null): bool
    {
        $data = [
            'status' => self::STATUS_FAILED,
            'completed_at' => now(),
            'processing_time' => $this->processingTime(),
        ];

        if ($error) {
            $errors = $this->errors ?? [];
            $errors[] = [
                'message' => $error,
                'timestamp' => now()->toDateTimeString(),
            ];
            $data['errors'] = $errors;
        }

        return $this->transition($data);
    }

    /**
     * Mark the job as cancelled
     */
    public function markAsCancelled(): bool
    {
        return $this->transition([
            'status' => self::STATUS_CANCELLED,
            'completed_at' => now(),
            'processing_time' => $this->processingTime(),
        ]);
    }

    /**
     * Only a waiting or running job can change its status: a cancelled, finished or deleted one stays as it is.
     *
     * @param  array<string, mixed>  $attributes
     */
    private function transition(array $attributes): bool
    {
        $changed = DB::transaction(function () use ($attributes): bool {
            $current = self::whereKey($this->getKey())->lockForUpdate()->value('status');

            return in_array($current, [self::STATUS_PENDING, self::STATUS_PROCESSING], true) && $this->update($attributes);
        });

        if ($changed && in_array($attributes['status'], [self::STATUS_COMPLETED, self::STATUS_CANCELLED], true)) {
            $this->discardUpload();
        }

        return $changed;
    }

    private function processingTime(): ?int
    {
        return $this->started_at === null ? null : (int) Carbon::parse($this->started_at)->diffInSeconds(now(), true);
    }

    /**
     * Get the progress percentage
     */
    public function getProgressPercentage(): int
    {
        if ($this->total_records === 0) {
            return 0;
        }

        return (int) (($this->processed_records / $this->total_records) * 100);
    }

    /**
     * Check if the job is in progress
     */
    public function isInProgress(): bool
    {
        return in_array($this->status, [self::STATUS_PENDING, self::STATUS_PROCESSING]);
    }

    /**
     * Check if the job is completed
     */
    public function isCompleted(): bool
    {
        return $this->status === self::STATUS_COMPLETED;
    }

    /**
     * Check if the job has failed
     */
    public function hasFailed(): bool
    {
        return $this->status === self::STATUS_FAILED;
    }

    /**
     * Check if the job was cancelled
     */
    public function wasCancelled(): bool
    {
        return $this->status === self::STATUS_CANCELLED;
    }
}
