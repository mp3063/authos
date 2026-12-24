<?php

namespace App\Services;

use App\Exports\SpreadsheetText;
use App\Exports\UserColumns;
use App\Exports\UsersExport;
use App\Imports\UsersImport;
use App\Models\Organization;
use App\Models\Role;
use App\Models\User;
use App\Services\BulkImport\Parsers\JsonParser;
use Carbon\Carbon;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Storage;
use Illuminate\Validation\ValidationException;
use League\Csv\Writer;
use Maatwebsite\Excel\Facades\Excel;
use RuntimeException;
use SplTempFileObject;

class BulkUserDataService
{
    public function __construct(
        protected InvitationService $invitationService,
        protected UserRoleService $userRoleService,
    ) {}

    /**
     * Export users to CSV or Excel format
     */
    public function exportUsers(Organization $organization, string $format = 'csv', array $filters = []): string
    {
        $result = $this->exportUsersExtended($organization, ['format' => $format] + $filters);

        return $result['download_url'];
    }

    /**
     * Export users to CSV or Excel format (extended method)
     */
    public function exportUsersExtended(Organization $organization, array $options): array
    {
        $format = $options['format'] ?? 'csv';
        $fields = $options['fields'] ?? null;
        $columns = new UserColumns($fields);
        $includeRoles = ($options['include_roles'] ?? true) || in_array('roles', $fields ?? [], true);
        $includeApplications = ($options['include_applications'] ?? true) || in_array('applications', $fields ?? [], true);
        $includeActivity = $options['include_activity'] ?? false;

        // Build user query - filter by organization
        $query = User::where('organization_id', $organization->id)->withLastLogin();

        // Optionally filter by applications if specified
        if (! empty($options['application_ids'])) {
            $query->whereHas('applications', function ($subQuery) use ($options) {
                $subQuery->whereIn('application_id', $options['application_ids']);
            });
        }

        if (! empty($options['date_from']) && ! empty($options['date_to'])) {
            $query->whereBetween('created_at', [
                Carbon::parse($options['date_from'])->startOfDay(),
                Carbon::parse($options['date_to'])->endOfDay(),
            ]);
        }

        $this->applyRequestFilters($query, $organization, $options);

        // Load relationships
        $with = [];
        if ($includeRoles) {
            $with['customRoles'] = fn ($customRoles) => $customRoles->where('custom_roles.organization_id', $organization->id);
        }
        if ($includeApplications || $includeActivity) {
            $with['applications'] = fn ($applications) => $applications->where('applications.organization_id', $organization->id);
        }

        $users = $query->with($with)->get();

        if ($includeRoles) {
            $users->each(fn (User $user) => $user->setRelation('roles', Role::query()
                ->whereIn('id', $this->userRoleService->assignedRoleIds($user))
                ->where(fn ($scoped) => $scoped->whereNull('organization_id')->orWhere('organization_id', $organization->id))
                ->get()
                ->unique('name')
                ->values()));
        }

        // Generate filename
        $filename = sprintf(
            'users_export_%s_%s.%s',
            $organization->slug,
            now()->format('Y-m-d_H-i-s'),
            $format
        );

        // Export using Laravel Excel or CSV
        $exportPath = 'exports/'.$filename;

        if ($format === 'xlsx') {
            Excel::store(new UsersExport($users, $includeRoles, $includeApplications, $includeActivity, $columns), $exportPath, 'local');
        } elseif ($format === 'json') {
            Storage::disk('local')->put($exportPath, $this->jsonExport($users, $columns, $includeRoles, $includeApplications));
        } else {
            $this->generateCsvExport($users, $exportPath, $columns, $includeRoles, $includeApplications);
        }

        $downloadUrl = Storage::disk('local')->temporaryUrl($exportPath, now()->addHours(24));

        return [
            'download_url' => $downloadUrl,
            'filename' => $filename,
            'users_count' => $users->count(),
            'format' => $format,
            'expires_at' => now()->addHours(24), // Files expire in 24 hours
        ];
    }

    /**
     * @param  Builder<User>  $query
     * @param  array<string, mixed>  $filters
     */
    private function applyRequestFilters(Builder $query, Organization $organization, array $filters): void
    {
        $query
            ->when(isset($filters['is_active']), fn (Builder $users) => $users->where('is_active', filter_var($filters['is_active'], FILTER_VALIDATE_BOOLEAN)))
            ->when(isset($filters['has_mfa']), fn (Builder $users) => $users->whereNull('mfa_methods', 'and', filter_var($filters['has_mfa'], FILTER_VALIDATE_BOOLEAN)))
            ->when($filters['role'] ?? null, fn (Builder $users, string $role) => $users->withRoleInOrganization($role, $organization->id))
            ->when($filters['created_after'] ?? null, fn (Builder $users, string $date) => $users->where('created_at', '>=', Carbon::parse($date)->startOfDay()))
            ->when($filters['created_before'] ?? null, fn (Builder $users, string $date) => $users->where('created_at', '<=', Carbon::parse($date)->endOfDay()));
    }

    /**
     * Direct exports have no database row; their name ends in the time of the export
     */
    public function purgeExpiredExports(bool $dryRun = false): int
    {
        $expired = OldFiles::matching(Storage::disk('local'), 'exports', '/\/users_export_.+_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.(csv|xlsx|json)$/', now()->subDay());

        return $dryRun ? count($expired) : count(array_filter($expired, fn (string $path): bool => Storage::disk('local')->delete($path)));
    }

    /**
     * Import users from a CSV, Excel or JSON file
     *
     * @throws ValidationException
     */
    public function importUsersExtended(
        UploadedFile $file,
        Organization $organization,
        array $options,
        User $currentUser
    ): array {
        $sendInvitations = $options['send_invitations'] ?? false;
        $defaultRole = $options['default_role'] ?? 'user';
        $updateExisting = $options['update_existing'] ?? false;

        $import = new UsersImport(
            $organization,
            $currentUser,
            $sendInvitations,
            $defaultRole,
            $updateExisting,
            $this->invitationService,
            $this->userRoleService
        );

        if (strtolower($file->getClientOriginalExtension()) === 'json') {
            $import->collection($this->jsonRows($file));
        } else {
            Excel::import($import, $file);
        }

        return $import->getResults();
    }

    /**
     * @return Collection<int, Collection<array-key, mixed>>
     *
     * @throws ValidationException
     */
    private function jsonRows(UploadedFile $file): Collection
    {
        try {
            return collect(iterator_to_array((new JsonParser)->parse($file), false))->map(fn (array $record): Collection => collect($record));
        } catch (RuntimeException $exception) {
            throw ValidationException::withMessages(['file' => "The file cannot be read: {$exception->getMessage()}."]);
        }
    }

    /**
     * @param  Collection<int, User>  $users
     */
    private function jsonExport(Collection $users, UserColumns $columns, bool $includeRoles, bool $includeApplications): string
    {
        return $users->map(fn (User $user): array => [
            ...$columns->values($user),
            ...($includeRoles ? ['roles' => $user->roles->pluck('name'), 'custom_roles' => $user->customRoles->pluck('name')] : []),
            ...($includeApplications ? ['applications' => $user->applications->pluck('name')] : []),
        ])->values()->toJson();
    }

    /**
     * Generate CSV export
     */
    private function generateCsvExport(Collection $users, string $exportPath, UserColumns $columns, bool $includeRoles, bool $includeApplications): void
    {
        $csv = Writer::createFromFileObject(new SplTempFileObject);

        // Headers
        $headers = $columns->headings();
        if ($includeRoles) {
            $headers[] = 'Roles';
            $headers[] = 'Custom Roles';
        }
        if ($includeApplications) {
            $headers[] = 'Applications';
        }

        $csv->insertOne($headers);

        // Data rows
        foreach ($users as $user) {
            $row = $columns->texts($user);

            if ($includeRoles) {
                $row[] = $user->roles->pluck('name')->join(', ');
                $row[] = $user->customRoles->pluck('name')->join(', ');
            }

            if ($includeApplications) {
                $row[] = $user->applications->pluck('name')->join(', ');
            }

            $csv->insertOne(SpreadsheetText::escapeRow($row));
        }

        $csvContent = $csv->toString();
        Storage::disk('local')->put($exportPath, $csvContent);
    }
}
