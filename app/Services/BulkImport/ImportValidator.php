<?php

namespace App\Services\BulkImport;

use App\Models\User;
use App\Services\BulkImport\Contracts\FileParserInterface;
use App\Services\BulkImport\DTOs\ImportOptions;
use App\Services\BulkImport\DTOs\ValidationResult;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;
use Spatie\Permission\Models\Role;

class ImportValidator
{
    private array $validRecords = [];

    private array $invalidRecords = [];

    private array $summary = [];

    /** @var array<string, bool> */
    private array $mailDomains = [];

    /**
     * @param  array<string, int>  $importedEmails  users that an earlier attempt of the same job created, keyed by email
     */
    public function __construct(
        private readonly ImportOptions $options,
        private readonly ImportRoles $roles,
        private readonly array $importedEmails = [],
    ) {}

    /**
     * Validate all records from the parsed file
     */
    public function validate(iterable $records): ValidationResult
    {
        $this->validRecords = [];
        $this->invalidRecords = [];
        $this->summary = [
            'duplicate_emails' => 0,
            'invalid_emails' => 0,
            'missing_required_fields' => 0,
            'invalid_roles' => 0,
        ];

        foreach ($records as $rowNumber => $record) {
            $this->validateRecord($rowNumber, $record);
        }

        return new ValidationResult(
            validRecords: $this->validRecords,
            invalidRecords: $this->invalidRecords,
            summary: $this->summary
        );
    }

    /**
     * Validate a single record
     */
    private function validateRecord(int $rowNumber, array $record): void
    {
        if (! $this->isUtf8($record)) {
            $this->invalidRecords[] = [
                'row' => $rowNumber,
                'data' => $this->emailOnly($record),
                'errors' => ['The row is not UTF-8 text. Save the file as CSV UTF-8 and upload it again.'],
            ];

            return;
        }

        $errors = array_merge(
            $this->tally($this->validateRequiredFields($record), 'missing_required_fields'),
            $this->validateEmailField($record),
            $this->validateRoleField($record),
        );

        if (isset($record['name']) && strlen($record['name']) > 255) {
            $errors[] = 'Name must not exceed 255 characters';
        }

        if (isset($record[FileParserInterface::EXTRA_COLUMNS])) {
            $errors = ['The row has more columns than the header'];
            // The cells are shifted: a password can sit in any column.
            $record = $this->emailOnly($record);
        }

        if (empty($errors)) {
            $this->validRecords[] = [
                'row' => $rowNumber,
                'data' => $this->normalizeRecord($record),
            ];
        } else {
            $this->invalidRecords[] = [
                'row' => $rowNumber,
                'data' => $record,
                'errors' => $errors,
            ];
        }
    }

    private function isUtf8(array $record): bool
    {
        $texts = array_filter([...array_keys($record), ...array_values($record)], is_string(...));

        return mb_check_encoding($texts, 'UTF-8');
    }

    private function emailOnly(array $record): array
    {
        return array_filter(['email' => filter_var($record['email'] ?? null, FILTER_VALIDATE_EMAIL)]);
    }

    /**
     * Count a failed check in the summary and pass its errors through
     */
    private function tally(array $errors, string $summaryKey): array
    {
        if (! empty($errors)) {
            $this->summary[$summaryKey]++;
        }

        return $errors;
    }

    private function validateEmailField(array $record): array
    {
        if (! isset($record['email'])) {
            return [];
        }

        $emailErrors = $this->tally($this->validateEmail($record['email']), 'invalid_emails');
        if (! empty($emailErrors)) {
            return $emailErrors;
        }

        return $this->tally($this->checkDuplicateEmail($record['email']), 'duplicate_emails');
    }

    private function validateRoleField(array $record): array
    {
        $role = $this->roleName($record);
        if ($role === null) {
            return [];
        }

        return $this->tally($this->validateRole($role, $record), 'invalid_roles');
    }

    /**
     * Validate required fields are present
     */
    private function validateRequiredFields(array $record): array
    {
        $errors = [];

        foreach (['email', 'name'] as $field) {
            if (! isset($record[$field]) || trim($record[$field]) === '') {
                $errors[] = "Field '{$field}' is required";
            }
        }

        return $errors;
    }

    /**
     * Validate email format
     */
    private function validateEmail(string $email): array
    {
        $valid = Validator::make(['email' => $email], ['email' => 'required|email:rfc'])->passes()
            && $this->receivesMail(strtolower(Str::afterLast($email, '@')));

        return $valid ? [] : ['Invalid email format'];
    }

    private function receivesMail(string $domain): bool
    {
        // The answer counts for every row of the domain, so a failed lookup gets a second try.
        return $this->mailDomains[$domain] ??= $this->lookUp($domain) || $this->lookUp($domain);
    }

    /** @phpstan-impure */
    private function lookUp(string $domain): bool
    {
        return Validator::make(['email' => "postmaster@{$domain}"], ['email' => 'email:dns'])->passes();
    }

    /**
     * Check for duplicate email in database
     */
    private function checkDuplicateEmail(string $email): array
    {
        // If updating existing users is allowed, duplicates are OK
        if ($this->options->updateExisting || $this->importedEarlier($email)) {
            return [];
        }

        return $this->isMember($email) ? ['Email already exists in the system'] : [];
    }

    private function importedEarlier(string $email): bool
    {
        return isset($this->importedEmails[User::normalizeEmail($email)]);
    }

    private function isMember(string $email): bool
    {
        return User::forEmail($email)
            ->when($this->options->organizationId, function ($query) {
                $query->where('organization_id', $this->options->organizationId);
            })
            ->exists();
    }

    /**
     * The role a new user of this row gets, if any.
     *
     * @param  array<string, mixed>  $record
     */
    private function roleName(array $record): mixed
    {
        $role = $record['role'] ?? null;
        if (is_scalar($role)) {
            $role = trim((string) $role);
        }

        return $role === null || $role === '' || $role === [] ? $this->options->defaultRole : $role;
    }

    /**
     * Validate that the role exists and that a new user may get it
     *
     * @param  array<string, mixed>  $record
     */
    private function validateRole(mixed $roleName, array $record): array
    {
        $exists = is_string($roleName) && Role::where('name', $roleName)
            ->when($this->options->organizationId, function ($query) {
                $query->where(function ($subQuery) {
                    $subQuery->where('organization_id', $this->options->organizationId)
                        ->orWhereNull('organization_id');
                });
            })
            ->exists();

        if (! $exists) {
            return ['The role does not exist'];
        }

        if ($this->roles->grantable($roleName) !== null || $this->keepsItsRoles($record['email'] ?? null)) {
            return [];
        }

        return [ImportRoles::denial($roleName)];
    }

    private function keepsItsRoles(mixed $email): bool
    {
        return is_string($email)
            && ($this->importedEarlier($email) || ($this->options->updateExisting && $this->isMember($email)));
    }

    /**
     * Normalize record data
     */
    private function normalizeRecord(array $record): array
    {
        return [
            'email' => trim(strtolower($record['email'])),
            'name' => trim($record['name']),
            'role' => $this->roleName($record),
            'organization_id' => $record['organization_id'] ?? $this->options->organizationId,
            'metadata' => $record['metadata'] ?? null,
        ];
    }
}
