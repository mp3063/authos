<?php

namespace App\Services\BulkImport;

use App\Models\BulkImportJob;
use App\Models\User;

class EarlierAttempt
{
    /**
     * @param  array<int, true>  $rows
     * @param  array<string, true>  $unnumbered  emails of users from before the row was stored
     * @param  array<string, true>  $emails
     */
    private function __construct(
        private readonly array $rows,
        private array $unnumbered,
        private readonly array $emails,
    ) {}

    public static function fromJob(BulkImportJob $job): self
    {
        $users = User::withTrashed()->where('bulk_import_job_id', $job->id)->toBase()->get(['email', 'bulk_import_row']);
        [$numbered, $unnumbered] = $users->partition(fn (object $user): bool => $user->bulk_import_row !== null);

        return new self(
            array_fill_keys($numbered->pluck('bulk_import_row')->all(), true),
            array_fill_keys($unnumbered->pluck('email')->all(), true),
            array_fill_keys($users->pluck('email')->all(), true),
        );
    }

    /**
     * Whether this row, or another row with the same email, made a user.
     */
    public function created(int $row, mixed $email): bool
    {
        return isset($this->rows[$row]) || (is_string($email) && isset($this->emails[User::normalizeEmail($email)]));
    }

    /**
     * Whether this very row made a user. An email counts once: the same email further down is a duplicate.
     */
    public function claim(int $row, string $email): bool
    {
        if (isset($this->rows[$row])) {
            return true;
        }

        $email = User::normalizeEmail($email);
        $isKnown = isset($this->unnumbered[$email]);
        unset($this->unnumbered[$email]);

        return $isKnown;
    }
}
