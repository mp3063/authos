<?php

namespace App\Filament\Resources;

use App\Filament\Resources\PermissionResource\Pages\CreatePermission;
use App\Filament\Resources\PermissionResource\Pages\EditPermission;
use App\Filament\Resources\PermissionResource\Pages\ListPermissions;
use App\Filament\Resources\PermissionResource\Pages\ViewPermission;
use App\Models\Permission;
use App\Models\Role;
use App\Models\User;
use App\Services\CacheInvalidationService;
use BackedEnum;
use Filament\Actions\Action;
use Filament\Actions\ActionGroup;
use Filament\Actions\BulkAction;
use Filament\Actions\BulkActionGroup;
use Filament\Actions\DeleteAction;
use Filament\Actions\DeleteBulkAction;
use Filament\Actions\EditAction;
use Filament\Actions\ViewAction;
use Filament\Facades\Filament;
use Filament\Forms\Components\Select;
use Filament\Forms\Components\TextInput;
use Filament\Notifications\Notification;
use Filament\Resources\Resource;
use Filament\Schemas\Components\Section;
use Filament\Schemas\Schema;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\Filter;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Table;
use Illuminate\Auth\Access\Response;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Builder as EloquentBuilder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Validation\Rules\Unique;
use UnitEnum;

class PermissionResource extends Resource
{
    protected static ?string $model = Permission::class;

    protected static string|BackedEnum|null $navigationIcon = null;

    protected static string|UnitEnum|null $navigationGroup = 'Access Control';

    protected static ?int $navigationSort = 2;

    protected static ?string $recordTitleAttribute = 'name';

    /**
     * @throws \Throwable
     */
    public static function form(Schema $schema): Schema
    {
        /** @var User|null $user */
        $user = Filament::auth()->user();

        return $schema
            ->schema([
                Section::make('Permission Information')
                    ->schema([
                        TextInput::make('name')
                            ->required()
                            ->unique(ignoreRecord: true, modifyRuleUsing: fn (Unique $rule, $get, $record): Unique => $rule->where('organization_id', $get('organization_id') ?? $record?->organization_id))
                            ->notIn(Permission::POLICY_ABILITY_NAMES)
                            ->maxLength(255)
                            ->helperText('Permission identifier (e.g., create-users, manage-applications)'),

                        // Hidden field to set organization_id for non-super admins
                        Select::make('organization_id')
                            ->relationship('organization', 'name')
                            ->default($user && $user->isSuperAdmin() ? null : $user?->organization_id)
                            ->disabled(! ($user && $user->isSuperAdmin()))
                            ->hidden(! ($user && $user->isSuperAdmin()))
                            ->reactive() // Update roles when organization changes
                            ->helperText($user && $user->isSuperAdmin() ? 'Leave empty for global permission' : 'Organization scope'),
                    ])->columns(),

                Section::make('Assignment')
                    ->schema([
                        Select::make('roles')
                            ->relationship('roles', 'name', function ($query, $get, $record) {
                                // Get the permission's organization_id (from form data or existing record)
                                $organizationId = $get('organization_id') ?? $record?->organization_id;

                                // CRITICAL FIX: Deduplicate roles - prioritize organization-specific over global
                                // Use a subquery to find role names that exist for this specific organization
                                $orgSpecificNames = \Spatie\Permission\Models\Role::query()
                                    ->where('organization_id', $organizationId)
                                    ->pluck('name');

                                // Show organization-specific roles + global roles not in organization scope
                                $query->where(function ($subQuery) use ($organizationId, $orgSpecificNames) {
                                    $subQuery->where('organization_id', $organizationId)
                                        ->orWhere(function ($q2) use ($orgSpecificNames) {
                                            $q2->whereNull('organization_id')
                                                ->whereNotIn('name', $orgSpecificNames);
                                        });
                                });
                            })
                            ->multiple()
                            ->preload()
                            ->searchable()
                            ->helperText('Roles that should have this permission'),
                    ]),
            ]);
    }

    /**
     * @throws \Throwable
     */
    public static function table(Table $table): Table
    {
        return $table
            ->columns(self::tableColumns())
            ->filters(self::tableFilters())
            ->recordActions(self::tableRecordActions())
            ->toolbarActions(self::tableToolbarActions())
            ->defaultSort('name');
    }

    private static function tableColumns(): array
    {
        return [
            TextColumn::make('name')
                ->searchable()
                ->sortable()
                ->weight('bold')
                ->badge()
                ->color('success'),

            TextColumn::make('organization.name')
                ->label('Organization')
                ->badge()
                ->color(fn ($record) => $record->organization_id ? 'success' : 'warning')
                ->formatStateUsing(fn ($state, $record) => $state ?: 'Global')
                ->sortable()
                ->searchable(),

            TextColumn::make('category')
                ->label('Category')
                ->formatStateUsing(function ($record) {
                    if (str_contains($record->name, '.')) {
                        $parts = explode('.', $record->name);

                        return ucfirst($parts[0]);
                    }

                    $parts = explode(' ', $record->name);

                    return ucfirst($parts[1] ?? 'general');
                })
                ->badge()
                ->color('info'),

            TextColumn::make('roles_count')
                ->label('Roles')
                ->getStateUsing(function ($record) {
                    $organizationId = $record->organization_id;

                    // Get organization-specific role names to exclude from global roles
                    $orgSpecificNames = \Spatie\Permission\Models\Role::query()
                        ->where('organization_id', $organizationId)
                        ->pluck('name');

                    // Count unique roles
                    return $record->roles()
                        ->where(function ($subQuery) use ($organizationId, $orgSpecificNames) {
                            $subQuery->where('organization_id', $organizationId)
                                ->orWhere(function ($q2) use ($orgSpecificNames) {
                                    $q2->whereNull('organization_id')
                                        ->whereNotIn('name', $orgSpecificNames);
                                });
                        })
                        ->count();
                })
                ->sortable()
                ->alignCenter(),

            TextColumn::make('users_count')
                ->counts('users')
                ->label('Direct Users')
                ->sortable()
                ->alignCenter(),

            TextColumn::make('roles.name')
                ->label('Assigned Roles')
                ->getStateUsing(function ($record) {
                    $organizationId = $record->organization_id;

                    // Get organization-specific role names to exclude from global roles
                    $orgSpecificNames = \Spatie\Permission\Models\Role::query()
                        ->where('organization_id', $organizationId)
                        ->pluck('name');

                    // Get unique roles
                    return $record->roles()
                        ->where(function ($subQuery) use ($organizationId, $orgSpecificNames) {
                            $subQuery->where('organization_id', $organizationId)
                                ->orWhere(function ($q2) use ($orgSpecificNames) {
                                    $q2->whereNull('organization_id')
                                        ->whereNotIn('name', $orgSpecificNames);
                                });
                        })
                        ->pluck('name')
                        ->toArray();
                })
                ->listWithLineBreaks()
                ->limitList(3)
                ->expandableLimitedList()
                ->badge(),

            TextColumn::make('created_at')
                ->dateTime()
                ->sortable()
                ->toggleable(isToggledHiddenByDefault: true),

            TextColumn::make('updated_at')
                ->dateTime()
                ->sortable()
                ->toggleable(isToggledHiddenByDefault: true),
        ];
    }

    private static function tableFilters(): array
    {
        return [
            SelectFilter::make('organization_id')
                ->label('Organization')
                ->relationship('organization', 'name')
                ->placeholder('All Organizations')
                ->visible(fn () => Filament::auth()->user()->isSuperAdmin()),

            Filter::make('scope')
                ->label('Permission Scope')
                ->schema([
                    Select::make('scope')->options([
                        'global' => 'Global Permissions',
                        'organization' => 'Organization Permissions',
                    ])->placeholder('All Permissions'),
                ])
                ->query(function (Builder $query, array $data): Builder {
                    return match ($data['scope'] ?? null) {
                        'global' => $query->whereNull('organization_id'),
                        'organization' => $query->whereNotNull('organization_id'),
                        default => $query,
                    };
                })
                ->visible(fn () => Filament::auth()->user()->isSuperAdmin()),

            SelectFilter::make('category')
                ->options([
                    'users' => 'User Management',
                    'applications' => 'Application Management',
                    'organizations' => 'Organization Management',
                    'roles' => 'Role Management',
                    'permissions' => 'Permission Management',
                    'auth_logs' => 'Log Management',
                    'system' => 'System Administration',
                ])
                ->query(function (Builder $query, array $data): Builder {
                    return $query->when(
                        $data['value'],
                        fn (Builder $query, $category): Builder => $query->where(fn (Builder $names): Builder => $names
                            ->where('name', 'like', "$category.%")
                            ->orWhere('name', 'like', "%$category%")),
                    );
                }),

            Filter::make('has_roles')
                ->query(fn (Builder $query): Builder => $query->has('roles'))
                ->label('Assigned to Roles'),

            Filter::make('direct_user_permissions')
                ->query(fn (Builder $query): Builder => $query->has('users'))
                ->label('Direct User Permissions'),
        ];
    }

    private static function tableRecordActions(): array
    {
        return [
            ActionGroup::make([
                ViewAction::make(),
                EditAction::make(),

                Action::make('assign_to_role')
                    ->authorize('update')
                    ->label('Assign to Role')
                    ->icon('heroicon-o-plus')
                    ->color('success')
                    ->schema([
                        Select::make('role')
                            ->relationship('roles', 'name', function ($query, Permission $record) {
                                $organizationId = $record->getAttribute('organization_id');

                                // Deduplicate roles
                                $orgSpecificNames = \Spatie\Permission\Models\Role::query()
                                    ->where('organization_id', $organizationId)
                                    ->pluck('name');

                                $query->where(function ($subQuery) use ($organizationId, $orgSpecificNames) {
                                    $subQuery->where('organization_id', $organizationId)
                                        ->orWhere(function ($q2) use ($orgSpecificNames) {
                                            $q2->whereNull('organization_id')
                                                ->whereNotIn('name', $orgSpecificNames);
                                        });
                                });
                            })
                            ->required()
                            ->searchable()
                            ->preload(),
                    ])
                    ->action(function ($record, $data) {
                        $record->roles()->syncWithoutDetaching([$data['role']]);
                        app(CacheInvalidationService::class)->invalidateDefinitionCaches(Role::whereKey($data['role'])->value('organization_id'));
                        Notification::make()
                            ->title('Permission assigned to role')
                            ->success()
                            ->send();
                    }),

                DeleteAction::make()
                    ->requiresConfirmation()
                    ->modalDescription('Are you sure you want to delete this permission? This will remove it from all roles and users.')
                    ->before(function ($record) {
                        if ($record->roles()->count() > 0 || $record->users()->count() > 0) {
                            Notification::make()
                                ->title('Warning: Permission in use')
                                ->body('This permission is assigned to roles or users.')
                                ->warning()
                                ->send();
                        }
                    }),
            ]),
        ];
    }

    private static function tableToolbarActions(): array
    {
        return [
            BulkActionGroup::make([
                DeleteBulkAction::make()
                    ->authorizeIndividualRecords()
                    ->requiresConfirmation()
                    ->modalDescription('Are you sure you want to delete these permissions?'),

                BulkAction::make('assign_to_role')
                    ->authorize('update')
                    ->authorizeIndividualRecords('update')
                    ->label('Assign to Role')
                    ->icon('heroicon-o-user-group')
                    ->color('success')
                    ->schema([
                        Select::make('role')
                            ->options(function ($livewire) {
                                // Get the first selected record to determine the organization
                                $records = $livewire->getSelectedTableRecords();
                                if ($records->isEmpty()) {
                                    return [];
                                }

                                $firstRecord = $records->first();
                                $organizationId = $firstRecord->organization_id;

                                // Deduplicate roles
                                $orgSpecificNames = \Spatie\Permission\Models\Role::query()
                                    ->where('organization_id', $organizationId)
                                    ->pluck('name');

                                return \Spatie\Permission\Models\Role::query()
                                    ->where(function ($subQuery) use ($organizationId, $orgSpecificNames) {
                                        $subQuery->where('organization_id', $organizationId)
                                            ->orWhere(function ($q2) use ($orgSpecificNames) {
                                                $q2->whereNull('organization_id')
                                                    ->whereNotIn('name', $orgSpecificNames);
                                            });
                                    })
                                    ->pluck('name', 'id')
                                    ->toArray();
                            })
                            ->required()
                            ->searchable()
                            ->preload(),
                    ])
                    ->action(function ($records, $data) {
                        $role = Role::find($data['role']);
                        foreach ($records as $record) {
                            $role->permissions()->syncWithoutDetaching([$record->id]);
                        }
                        app(CacheInvalidationService::class)->invalidateDefinitionCaches(Role::whereKey($data['role'])->value('organization_id'));
                    })
                    ->successNotificationTitle('Permissions assigned to role')
                    ->failureNotificationTitle(fn (int $successCount, int $totalCount): string => "{$successCount} of {$totalCount} permissions assigned to role"),
            ]),
        ];
    }

    public static function getPages(): array
    {
        return [
            'index' => ListPermissions::route('/'),
            'create' => CreatePermission::route('/create'),
            'view' => ViewPermission::route('/{record}'),
            'edit' => EditPermission::route('/{record}/edit'),
        ];
    }

    public static function getNavigationBadgeColor(): string|array|null
    {
        return 'success';
    }

    public static function getNavigationBadge(): ?string
    {
        /** @var User|null $user */
        $user = Filament::auth()->user();

        if ($user && $user->isSuperAdmin()) {
            return static::getModel()::count();
        }

        return static::getModel()::where(function ($query) use ($user) {
            $query->where('organization_id', $user?->organization_id)
                ->orWhereNull('organization_id');
        })->count();
    }

    public static function getEloquentQuery(): EloquentBuilder
    {
        $query = parent::getEloquentQuery();

        /** @var User|null $user */
        $user = Filament::auth()->user();

        // Super admins can see all permissions
        if ($user && $user->isSuperAdmin()) {
            return $query;
        }

        // Organization users can only see their organization's permissions + global permissions
        return $query->where(function ($subQuery) use ($user) {
            $subQuery->where('organization_id', $user?->organization_id)
                ->orWhereNull('organization_id');
        });
    }

    public static function getDeleteAuthorizationResponse(Model $record): Response
    {
        if (str_starts_with($record->name, 'system.') || in_array($record->name, ['admin.access', 'access admin panel'], true)) {
            return Response::deny();
        }

        return parent::getDeleteAuthorizationResponse($record);
    }
}
