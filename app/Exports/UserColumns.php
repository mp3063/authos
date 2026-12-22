<?php

namespace App\Exports;

use App\Models\User;
use Illuminate\Support\Arr;

final readonly class UserColumns
{
    private const array HEADINGS = [
        'id' => 'ID',
        'name' => 'Name',
        'email' => 'Email',
        'created_at' => 'Created At',
        'updated_at' => 'Updated At',
        'last_login_at' => 'Last Login',
        'mfa_enabled' => 'MFA Enabled',
        'is_active' => 'Status',
    ];

    /** @var array<string, string> */
    private array $headings;

    /**
     * @param  array<int, string>|null  $fields  null for the standard columns
     */
    public function __construct(?array $fields = null)
    {
        $this->headings = $fields === null ? Arr::except(self::HEADINGS, 'updated_at') : Arr::only(self::HEADINGS, $fields);
    }

    /**
     * @return array<int, string>
     */
    public function headings(): array
    {
        return array_values($this->headings);
    }

    /**
     * @return array<string, mixed>
     */
    public function values(User $user): array
    {
        return array_intersect_key([
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'created_at' => $user->created_at,
            'updated_at' => $user->updated_at,
            'last_login_at' => $user->getAttribute('last_login_at'),
            'mfa_enabled' => $user->hasMfaEnabled(),
            'is_active' => $user->is_active,
        ], $this->headings);
    }

    /**
     * @return array<int, mixed>
     */
    public function texts(User $user): array
    {
        return array_values(array_intersect_key([
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'created_at' => $user->created_at?->format('Y-m-d H:i:s'),
            'updated_at' => $user->updated_at?->format('Y-m-d H:i:s'),
            'last_login_at' => $user->getAttribute('last_login_at')?->format('Y-m-d H:i:s') ?? 'Never',
            'mfa_enabled' => $user->hasMfaEnabled() ? 'Yes' : 'No',
            'is_active' => $user->is_active ? 'Active' : 'Inactive',
        ], $this->headings));
    }
}
