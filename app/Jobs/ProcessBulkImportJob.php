<?php

namespace App\Jobs;

use App\Exports\SpreadsheetText;
use App\Models\BulkImportJob;
use App\Models\User;
use App\Services\BulkImport\BulkImportService;
use App\Services\BulkImport\DTOs\ImportOptions;
use App\Services\BulkImport\ImportRoles;
use App\Services\BulkImport\ImportValidator;
use App\Services\UserRoleService;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

class ProcessBulkImportJob implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    public int $timeout = 600; // 10 minutes

    public int $tries = 3;

    /** @var array<int, int> */
    public array $backoff = [30, 120, 300];

    /**
     * Create a new job instance.
     */
    public function __construct(
        public BulkImportJob $importJob
    ) {}

    /**
     * Execute the job.
     */
    public function handle(?BulkImportService $service = null): void
    {
        Log::info("Starting bulk import job {$this->importJob->id}");

        if (! $this->importJob->creatorMayRun()) {
            $this->importJob->markAsFailed('The user who started this import may no longer import users.');

            return;
        }

        if (! $this->importJob->markAsProcessing()) {
            return;
        }

        try {
            // Get options
            $options = ImportOptions::fromArray($this->importJob->options ?? []);

            // Handle direct records (from test)
            if ($this->importJob->records) {
                $records = $this->importJob->records;
                $this->processDirectRecords($records, $options);
            } else {
                // The container passes null for a nullable parameter with a default.
                $service ??= app(BulkImportService::class);

                $this->importJob->discardErrorReport();
                $this->importJob->update([
                    'errors' => null,
                    'processed_records' => 0,
                    'successful_records' => 0,
                    'failed_records' => 0,
                ]);

                // Get parser
                $parser = $service->getParser($this->importJob->file_format);

                // Get file path
                $filePath = $this->importJob->fileDisk()->path($this->importJob->file_path);

                // Parse and validate records
                Log::info("Validating records for import job {$this->importJob->id}");
                $records = $parser->parse($filePath);
                $roles = $this->importRoles();
                $validator = new ImportValidator($options, $roles, $this->importedEmails());
                $validationResult = $validator->validate($records);

                // Store validation report
                $this->importJob->update([
                    'total_records' => $validationResult->getTotalRecords(),
                    'valid_records' => $validationResult->getValidCount(),
                    'invalid_records' => $validationResult->getInvalidCount(),
                ]);

                $this->importJob->storeValidationReport($validationResult->toArray());

                // Store invalid records as errors
                foreach ($validationResult->invalidRecords as $invalidRecord) {
                    $this->importJob->addValidationError(
                        $invalidRecord['row'],
                        $invalidRecord['data'],
                        $invalidRecord['errors']
                    );
                }

                // If skip_invalid is false and there are errors, fail the job
                if (! $options->skipInvalid && $validationResult->hasErrors()) {
                    $this->importJob->markAsFailed("Validation failed with {$validationResult->getInvalidCount()} invalid records");

                    return;
                }

                // Process valid records in batches
                if (! empty($validationResult->validRecords)) {
                    Log::info("Processing {$validationResult->getValidCount()} valid records");
                    $this->processRecords($validationResult->validRecords, $options, $roles, $this->importJob->processed_records);
                }

                if ($this->importJob->isStillProcessing()) {
                    $service->generateErrorReport($this->importJob);
                }
            }

            if (! $this->importJob->markAsCompleted()) {
                return;
            }

            if ($this->importJob->refresh()->failed_records > 0) {
                $this->importJob->update(['status' => BulkImportJob::STATUS_COMPLETED_WITH_ERRORS]);
            }

            Log::info("Completed bulk import job {$this->importJob->id}");

        } catch (\Exception $e) {
            Log::error("Failed bulk import job {$this->importJob->id}: ".$e->getMessage(), [
                'exception' => $e,
            ]);

            throw $e;
        }
    }

    /**
     * Process records directly without file parsing (for testing)
     */
    private function processDirectRecords(array $records, ImportOptions $options): void
    {
        $validRecords = [];
        $invalidRecords = [];

        // Simple validation
        foreach ($records as $index => $record) {
            if (empty($record['email']) || ! filter_var($record['email'], FILTER_VALIDATE_EMAIL)) {
                $invalidRecords[] = [
                    'row' => $index + 1,
                    'data' => $record,
                    'errors' => ['Invalid email address'],
                ];
            } else {
                $validRecords[] = array_merge($record, ['row' => $index + 1]);
            }
        }

        $this->importJob->update([
            'total_records' => count($records),
            'valid_records' => count($validRecords),
            'invalid_records' => count($invalidRecords),
        ]);

        // Store invalid records as errors (this will increment failed_records)
        foreach ($invalidRecords as $invalidRecord) {
            $this->importJob->addValidationError(
                $invalidRecord['row'],
                $invalidRecord['data'],
                $invalidRecord['errors']
            );
        }

        // Generate error report if there are validation errors
        if (! empty($invalidRecords)) {
            $this->generateSimpleErrorReport($invalidRecords);
        }

        // Process valid records
        if (! empty($validRecords)) {
            $this->processRecords($validRecords, $options, $this->importRoles(), count($invalidRecords));
        } else {
            // If no valid records, just update processed count with invalid records
            $this->importJob->update([
                'processed_records' => count($invalidRecords),
            ]);
        }
    }

    /**
     * Generate a simple error report for testing
     */
    private function generateSimpleErrorReport(array $invalidRecords): void
    {
        $handle = fopen('php://temp', 'r+');
        fputcsv($handle, ['Row', 'Email', 'Error'], escape: '');

        foreach ($invalidRecords as $record) {
            fputcsv($handle, SpreadsheetText::escapeRow([
                $record['row'],
                $record['data']['email'] ?? 'N/A',
                implode('; ', $record['errors']),
            ]), escape: '');
        }

        rewind($handle);
        $content = stream_get_contents($handle);
        fclose($handle);

        $fileName = 'errors/import_'.$this->importJob->id.'_errors.csv';
        $this->importJob->fileDisk()->put($fileName, $content);

        $this->importJob->update([
            'error_file_path' => $fileName,
        ]);
    }

    /**
     * Process valid records in batches
     */
    private function processRecords(array $records, ImportOptions $options, ImportRoles $roles, int $alreadyProcessedCount = 0): void
    {
        $batchSize = $options->batchSize ?? 100;
        $totalRecords = count($records);
        $processedCount = $this->importJob->processed_records; // Start with already processed records for resume support
        $successfulCount = $this->importJob->successful_records ?? 0;
        $failedCount = $this->importJob->failed_records ?? 0;

        // For resume functionality, check if we've already processed some valid records
        $validRecordsProcessed = $this->importJob->processed_records - $alreadyProcessedCount;
        $validRecordsProcessed = max(0, $validRecordsProcessed); // Ensure non-negative

        // Skip already processed records (for resume functionality)
        $recordsToProcess = array_slice($records, $validRecordsProcessed);

        $importedEarlier = $this->importedEmails();

        // One hash for all: bcrypt per row would run a large file into the job timeout. Nobody knows the password.
        $password = Hash::make(Str::random(64));

        // Process in batches
        foreach (array_chunk($recordsToProcess, $batchSize) as $batch) {
            if (! $this->importJob->isStillProcessing()) {
                return;
            }

            try {
                // Create users directly for test compatibility
                foreach ($batch as $record) {
                    $data = $record['data'] ?? $record;

                    $email = User::normalizeEmail($data['email']);

                    if (isset($importedEarlier[$email])) {
                        unset($importedEarlier[$email]);
                        $successfulCount++;

                        continue;
                    }

                    try {
                        $existing = $options->updateExisting ? $this->existingMember($data['email']) : null;

                        if ($existing !== null) {
                            if (! $this->updateExistingUser($existing, $data)) {
                                $this->importJob->addValidationError($record['row'] ?? 0, $data, ['You cannot update this user.']);
                                $failedCount++;

                                continue;
                            }

                            $successfulCount++;

                            continue;
                        }

                        $roleName = $data['role'] ?? $options->defaultRole;
                        $role = $roleName !== null ? $roles->grantable($roleName) : null;

                        if ($roleName !== null && $role === null) {
                            $this->importJob->addValidationError($record['row'] ?? 0, $data, [ImportRoles::denial($roleName)]);
                            $failedCount++;

                            continue;
                        }

                        $userData = [
                            'name' => $data['name'] ?? 'Unknown',
                            'email' => $data['email'],
                            'password' => $password,
                            'organization_id' => $this->importJob->organization_id,
                            'email_verified_at' => now(),
                        ];

                        DB::transaction(function () use ($userData, $role): void {
                            $user = new User($userData);
                            $user->bulk_import_job_id = $this->importJob->id;
                            $user->save();

                            if ($role !== null) {
                                app(UserRoleService::class)->syncRolesAs($this->importJob->createdBy, $user, collect([$role->id]));
                            }
                        });
                        $successfulCount++;
                    } catch (\Exception $e) {
                        $this->importJob->addValidationError($record['row'] ?? 0, $data, [$this->failureReason($data['email'])]);
                        $failedCount++;
                        Log::warning("Failed to import user {$data['email']}: ".$e->getMessage());
                    }
                }

                $processedCount += count($batch);

                // Update progress every batch
                $this->importJob->updateProgress([
                    'processed_records' => $processedCount,
                    'successful_records' => $successfulCount,
                    'failed_records' => $failedCount,
                ]);

                Log::info("Processed batch: {$processedCount}/{$totalRecords} records");

            } catch (\Exception $e) {
                Log::error('Batch processing error: '.$e->getMessage());

                // If not skipping invalid, re-throw to fail the entire import
                if (! $options->skipInvalid) {
                    throw $e;
                }

                // Otherwise, mark batch records as failed and continue
                $failedCount += count($batch);

                $this->importJob->updateProgress([
                    'processed_records' => $processedCount,
                    'failed_records' => $failedCount,
                ]);
            }
        }
    }

    private function existingMember(string $email): ?User
    {
        return User::forEmail($email)->where('organization_id', $this->importJob->organization_id)->first();
    }

    /**
     * @param  array<string, mixed>  $data
     */
    private function updateExistingUser(User $existing, array $data): bool
    {
        $creator = $this->importJob->createdBy;
        if (! $creator instanceof User || $creator->cannot('update', $existing)) {
            return false;
        }

        if (! empty($data['name'])) {
            $existing->update(['name' => $data['name']]);
        }

        return true;
    }

    private function failureReason(string $email): string
    {
        $existing = User::withTrashed()->forEmail($email)->first();

        return match (true) {
            $existing === null => 'The user could not be created.',
            $existing->trashed() => 'This email belongs to a deleted user.',
            default => 'A user with this email already exists.',
        };
    }

    private function importRoles(): ImportRoles
    {
        $creator = $this->importJob->createdBy;

        return new ImportRoles($creator instanceof User ? $creator : null, $this->importJob->organization_id, app(UserRoleService::class));
    }

    /**
     * Users that an earlier attempt of this job created.
     *
     * @return array<string, int>
     */
    private function importedEmails(): array
    {
        return User::where('bulk_import_job_id', $this->importJob->id)->pluck('id', 'email')->all();
    }

    /**
     * Handle a job failure.
     */
    public function failed(\Throwable $exception): void
    {
        Log::error("Bulk import job {$this->importJob->id} failed permanently", [
            'exception' => $exception,
        ]);

        $this->importJob->markAsFailed('Import failed');
    }
}
