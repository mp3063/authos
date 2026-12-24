<?php

namespace App\Filament\Resources;

use App\Filament\Concerns\ScopesToOrganization;
use App\Filament\Forms\JsonEncodedNestedValuesStateCast;
use App\Filament\Resources\OrganizationResource\Pages\CreateOrganization;
use App\Filament\Resources\OrganizationResource\Pages\EditOrganization;
use App\Filament\Resources\OrganizationResource\Pages\ListOrganizations;
use App\Filament\Resources\OrganizationResource\Pages\ViewOrganization;
use App\Filament\Resources\OrganizationResource\RelationManagers\ApplicationsRelationManager;
use App\Models\Organization;
use App\Rules\MemberPassword;
use BackedEnum;
use Closure;
use Filament\Actions\BulkAction;
use Filament\Actions\BulkActionGroup;
use Filament\Actions\DeleteAction;
use Filament\Actions\EditAction;
use Filament\Actions\ViewAction;
use Filament\Forms\Components\KeyValue;
use Filament\Forms\Components\TextInput;
use Filament\Forms\Components\Toggle;
use Filament\Infolists\Components\TextEntry;
use Filament\Resources\Resource;
use Filament\Schemas\Components\Section;
use Filament\Schemas\Components\StateCasts\KeyValueStateCast;
use Filament\Schemas\Components\Tabs;
use Filament\Schemas\Schema;
use Filament\Tables\Columns\IconColumn;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\Filter;
use Filament\Tables\Filters\TernaryFilter;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;
use UnitEnum;

class OrganizationResource extends Resource
{
    use ScopesToOrganization;

    protected static ?string $model = Organization::class;

    protected static string|BackedEnum|null $navigationIcon = null;

    protected static string|UnitEnum|null $navigationGroup = 'User Management';

    protected static ?int $navigationSort = 1;

    protected static ?string $recordTitleAttribute = 'name';

    public static function form(Schema $schema): Schema
    {
        return $schema->schema([
            Tabs::make('Organization Settings')->tabs([
                Tabs\Tab::make('Details')->schema([
                    Section::make('Organization Details')->schema([
                        TextInput::make('name')
                            ->required()
                            ->maxLength(255)
                            ->live(onBlur: true)
                            ->afterStateUpdated(function (string $context, $state, $set) {
                                if ($context === 'create') {
                                    $set('slug', Str::slug($state));
                                }
                            }),

                        TextInput::make('slug')
                            ->required()
                            ->maxLength(255)
                            ->unique(ignoreRecord: true)
                            ->alphaDash()
                            ->helperText('Used for API identification and URLs'),

                        Toggle::make('is_active')->default(true)->helperText('Inactive organizations cannot authenticate users'),

                        TextEntry::make('sign_up_link')
                            ->label('Sign-up link')
                            ->state(fn (Organization $record): string => route('filament.admin.auth.register', ['organization' => $record->slug]))
                            ->copyable()
                            ->helperText('Anybody with this link can create an account in the organization.')
                            ->visible(fn (?Organization $record): bool => $record?->allowsRegistration() ?? false),
                    ])->columns(2),

                    Section::make('Security Settings')->schema([
                        KeyValue::make('settings')->keyLabel('Setting')->valueLabel('Value')->default(Organization::DEFAULT_SETTINGS)
                            ->rule(fn (): Closure => self::validateSessionTimeout(...))
                            ->rule(fn (): Closure => self::validatePasswordPolicy(...))
                            ->helperText('Organization-specific security policies and configurations. The session timeout is the idle time in seconds; remove its row to switch it off. The password policy can only be stricter than the standard rule: 8 characters, upper and lower case, a number and a symbol. With allow_registration set to true, anybody with the sign-up link can join; with false, or without the row, only invited people can.'),
                    ]),
                ]),
            ])->columnSpanFull(),
        ]);
    }

    private static function validateSessionTimeout(string $attribute, mixed $settings, Closure $fail): void
    {
        $timeout = app(KeyValueStateCast::class)->get($settings)['session_timeout'] ?? null;

        if ($timeout !== null && filter_var($timeout, FILTER_VALIDATE_INT, ['options' => ['min_range' => Organization::MIN_SESSION_TIMEOUT, 'max_range' => Organization::MAX_SESSION_TIMEOUT]]) === false) {
            $fail('The session timeout must be between '.Organization::MIN_SESSION_TIMEOUT.' and '.Organization::MAX_SESSION_TIMEOUT.' seconds.');
        }
    }

    private static function validatePasswordPolicy(string $attribute, mixed $settings, Closure $fail): void
    {
        $settings = app(JsonEncodedNestedValuesStateCast::class)->get(app(KeyValueStateCast::class)->get($settings));
        $validator = Validator::make($settings, MemberPassword::policyRules('password_policy'));

        if ($validator->fails()) {
            $fail($validator->errors()->first());
        }
    }

    public static function table(Table $table): Table
    {
        return $table->columns([
            TextColumn::make('name')->searchable()->sortable()->weight('bold'),

            TextColumn::make('slug')->searchable()->sortable()->copyable()->copyMessage('Slug copied')->color('gray'),

            IconColumn::make('is_active')->boolean()->sortable()->label('Status'),

            TextColumn::make('applications_count')->counts('applications')->label('Apps')->sortable()->alignCenter(),

            TextColumn::make('settings.require_mfa')
                ->label('MFA Required')
                ->formatStateUsing(fn ($state) => $state ? 'Yes' : 'No')
                ->badge()
                ->color(fn ($state) => $state ? 'success' : 'gray'),

            TextColumn::make('created_at')->dateTime()->sortable()->toggleable(isToggledHiddenByDefault: true),

            TextColumn::make('updated_at')->dateTime()->sortable()->toggleable(isToggledHiddenByDefault: true),
        ])->filters(filters: [
            TernaryFilter::make('is_active')->label('Status')->boolean()->trueLabel('Active only')
                ->falseLabel('Inactive only')->native(false),

            Filter::make('has_applications')->query(fn (Builder $query): Builder => $query->has('applications'))->label('Has Applications'),

            Filter::make('requires_mfa')
                ->query(fn (Builder $query): Builder => $query->where(function (Builder $query): void {
                    foreach ([true, 1, '1', 'true', 'on', 'yes'] as $value) {
                        $query->orWhereJsonContains('settings->require_mfa', $value);
                    }
                }))
                ->label('Requires MFA'),
        ])->recordActions([
            ViewAction::make(),
            EditAction::make(),
            DeleteAction::make()
                ->requiresConfirmation()
                ->modalDescription('Are you sure you want to delete this organization? This will also remove all associated applications and user access.'),
        ])->toolbarActions([
            BulkActionGroup::make([
                BulkAction::make('delete')
                    ->authorizeIndividualRecords('delete')
                    ->label('Delete Selected')
                    ->requiresConfirmation()
                    ->action(fn ($records) => $records->each->delete())
                    ->successNotificationTitle('Organizations deleted'),

                BulkAction::make('activate')
                    ->authorizeIndividualRecords('update')
                    ->label('Activate')
                    ->icon('heroicon-o-check-circle')
                    ->action(fn ($records) => $records->each->update(['is_active' => true]))
                    ->requiresConfirmation()
                    ->modalDescription('The members of the selected organizations can sign in again.')
                    ->successNotificationTitle('Organizations activated'),

                BulkAction::make('deactivate')
                    ->authorizeIndividualRecords('update')
                    ->label('Deactivate')
                    ->icon('heroicon-o-no-symbol')
                    ->color('danger')
                    ->action(fn ($records) => $records->each->update(['is_active' => false]))
                    ->requiresConfirmation()
                    ->modalDescription('The members of the selected organizations are signed out and cannot sign in until the organization is activated again.')
                    ->successNotificationTitle('Organizations deactivated'),
            ]),
        ])->defaultSort('created_at', 'desc');
    }

    public static function getRelations(): array
    {
        return [
            ApplicationsRelationManager::class,
        ];
    }

    public static function getPages(): array
    {
        return [
            'index' => ListOrganizations::route('/'),
            'create' => CreateOrganization::route('/create'),
            'view' => ViewOrganization::route('/{record}'),
            'edit' => EditOrganization::route('/{record}/edit'),
        ];
    }

    public static function getEloquentQuery(): Builder
    {
        return static::scopeToOrganization(parent::getEloquentQuery(), 'id');
    }

    public static function getNavigationBadge(): ?string
    {
        return static::getEloquentQuery()->count();
    }

    public static function getNavigationBadgeColor(): string|array|null
    {
        return static::getEloquentQuery()->count() > 10 ? 'warning' : 'primary';
    }
}
