<?php

namespace Tests\Integration\Jobs;

use App\Models\BulkImportJob;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\Integration\IntegrationTestCase;

class BulkJobProcessingTimeTest extends IntegrationTestCase
{
    #[Test]
    #[TestWith(['markAsCompleted'])]
    #[TestWith(['markAsFailed'])]
    #[TestWith(['markAsCancelled'])]
    public function it_stores_the_elapsed_whole_seconds(string $finish): void
    {
        $this->freezeSecond();
        $job = BulkImportJob::factory()->create(['status' => BulkImportJob::STATUS_PROCESSING, 'started_at' => now()]);

        $this->travel(90)->seconds();
        $this->travel(400)->milliseconds();
        $job->{$finish}();

        $this->assertSame(90, $job->fresh()->processing_time);
    }

    #[Test]
    public function it_stores_no_time_for_a_job_that_never_started(): void
    {
        $job = BulkImportJob::factory()->create(['status' => BulkImportJob::STATUS_PENDING, 'started_at' => null]);

        $job->markAsCancelled();

        $this->assertNull($job->fresh()->processing_time);
    }
}
