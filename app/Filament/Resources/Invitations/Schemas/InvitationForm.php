<?php

namespace App\Filament\Resources\Invitations\Schemas;

use App\Filament\Concerns\ScopesToOrganization;
use App\Models\Invitation;
use App\Models\Organization;
use App\Models\User;
use App\Services\DefaultRoleAssigner;
use App\Services\UserRoleService;
use Filament\Facades\Filament;
use Filament\Forms\Components\DateTimePicker;
use Filament\Forms\Components\Select;
use Filament\Forms\Components\TextInput;
use Filament\Schemas\Components\Section;
use Filament\Schemas\Components\Utilities\Get;
use Filament\Schemas\Schema;
use Illuminate\Support\Collection;

class InvitationForm
{
    use ScopesToOrganization;

    public static function configure(Schema $schema): Schema
    {
        return $schema
            ->components([
                Section::make('Invitation Details')
                    ->description('Send an invitation to join an organization')
                    ->schema([
                        Select::make('organization_id')
                            ->label('Organization')
                            ->options(fn () => static::scopeToOrganization(Organization::query(), 'id')->pluck('name', 'id'))
                            ->visible(fn () => static::canChooseOrganization())
                            ->required()
                            ->live()
                            ->searchable(),

                        TextInput::make('email')
                            ->label('Email Address')
                            ->email()
                            ->disabledOn('edit')
                            ->required()
                            ->maxLength(255),

                        Select::make('role')
                            ->label('Role')
                            ->options(fn (Get $get, ?Invitation $record): array => self::roleOptions($record, $get('organization_id')))
                            ->default(DefaultRoleAssigner::ROLE_NAME)
                            ->afterStateHydrated(fn (Select $component, ?string $state) => $component->state(strcasecmp((string) $state, DefaultRoleAssigner::ROLE_NAME) === 0 ? DefaultRoleAssigner::ROLE_NAME : $state))
                            ->required(),

                        DateTimePicker::make('expires_at')
                            ->label('Expires At')
                            ->default(now()->addDays(7))
                            ->required(),
                    ])->columns(2),

                Section::make('Invitation Status')
                    ->description('Current status of the invitation')
                    ->schema([
                        DateTimePicker::make('accepted_at')
                            ->label('Accepted At')
                            ->disabled(),

                        Select::make('accepted_by')
                            ->label('Accepted By')
                            ->relationship('acceptor', 'name')
                            ->disabled(),
                    ])
                    ->columns(2)
                    ->visibleOn('edit'),
            ]);
    }

    /**
     * @return array<string, string>
     */
    private static function roleOptions(?Invitation $record, int|string|null $organizationId): array
    {
        $user = Filament::auth()->user();

        if (! $user instanceof User) {
            return [];
        }

        $organizationId = $record->organization_id ?? (static::canChooseOrganization() ? $organizationId : $user->organization_id);
        $storedRole = strcasecmp((string) $record?->role, DefaultRoleAssigner::ROLE_NAME) === 0 ? null : $record?->role;

        return app(UserRoleService::class)
            ->manageableRoles($user, $organizationId === null ? null : (int) $organizationId)
            ->whereNotNull('organization_id')
            ->pluck('name', 'name')
            ->when($storedRole, fn (Collection $names, string $role) => $names->put($role, $role))
            ->sort()
            ->all();
    }
}
