<?php

namespace App\Filament\Resources;

use App\Filament\Concerns\ScopesToOrganization;
use App\Filament\Resources\ApplicationResource\Pages\CreateApplication;
use App\Filament\Resources\ApplicationResource\Pages\EditApplication;
use App\Filament\Resources\ApplicationResource\Pages\ListApplications;
use App\Filament\Resources\ApplicationResource\Pages\ViewApplication;
use App\Filament\Resources\ApplicationResource\RelationManagers\UsersRelationManager;
use App\Models\Application;
use App\Rules\AllowedOrigin;
use App\Rules\RedirectUri;
use BackedEnum;
use Closure;
use Filament\Actions\Action;
use Filament\Actions\ActionGroup;
use Filament\Actions\BulkAction;
use Filament\Actions\BulkActionGroup;
use Filament\Actions\DeleteAction;
use Filament\Actions\DeleteBulkAction;
use Filament\Actions\EditAction;
use Filament\Actions\ViewAction;
use Filament\Facades\Filament;
use Filament\Forms\Components\CheckboxList;
use Filament\Forms\Components\KeyValue;
use Filament\Forms\Components\Select;
use Filament\Forms\Components\TagsInput;
use Filament\Forms\Components\TextInput;
use Filament\Forms\Components\Toggle;
use Filament\Notifications\Notification;
use Filament\Resources\Resource;
use Filament\Schemas\Components\Section;
use Filament\Schemas\Components\Utilities\Get;
use Filament\Schemas\Schema;
use Filament\Tables\Columns\IconColumn;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\Filter;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Filters\TernaryFilter;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Builder;
use UnitEnum;

class ApplicationResource extends Resource
{
    use ScopesToOrganization;

    protected static ?string $model = Application::class;

    protected static string|BackedEnum|null $navigationIcon = null;

    protected static string|UnitEnum|null $navigationGroup = 'OAuth Management';

    protected static ?int $navigationSort = 1;

    protected static ?string $recordTitleAttribute = 'name';

    public static function form(Schema $schema): Schema
    {
        return $schema->schema([
            // Row 1: OAuth Configuration - Full Width
            Section::make('OAuth Configuration')->description('Users of this organization can sign in only after they are granted access on the Users tab of this application.')->schema([
                TextInput::make('client_id')
                    ->label('Client ID')
                    ->copyable(copyMessage: 'Copied Client ID!', copyMessageDuration: 3000)
                    ->maxLength(255)
                    ->disabled()
                    ->dehydrated(false)
                    ->helperText('Auto-generated UUID for OAuth identification'),

                Select::make('client_type')
                    ->label('Client Type')
                    ->options([
                        'confidential' => 'Confidential (server-side, has a secret)',
                        'public' => 'Public (SPA or native app, PKCE, no secret)',
                    ])
                    ->default('confidential')
                    ->required()
                    ->disabled(fn (string $operation): bool => $operation === 'edit')
                    ->helperText('Public clients get no secret and must use PKCE. Cannot be changed later.'),

                TagsInput::make('redirect_uris')
                    ->label('Redirect URIs')
                    ->placeholder('https://example.com/callback')
                    ->required()
                    ->rules(['array', 'max:'.config('oauth.clients.max_redirect_uris')])
                    ->nestedRecursiveRules([fn (Get $get): RedirectUri => new RedirectUri($get('client_type') === 'public')])
                    ->helperText('Valid redirect URIs for OAuth authorization flows'),

                TagsInput::make('post_logout_redirect_uris')
                    ->label('Post-Logout Redirect URIs')
                    ->placeholder('https://example.com/signed-out')
                    ->rules(['array', 'max:'.config('oauth.clients.max_redirect_uris')])
                    ->nestedRecursiveRules([fn (Get $get): RedirectUri => new RedirectUri($get('client_type') === 'public')])
                    ->helperText('Where users may return after signing out; must match exactly'),

                TagsInput::make('allowed_origins')
                    ->label('Allowed Origins')
                    ->placeholder('https://example.com')
                    ->nestedRecursiveRules([new AllowedOrigin])
                    ->helperText('Browser origins allowed to call the OAuth, OIDC discovery and token endpoints (scheme://host[:port])'),

                CheckboxList::make('allowed_grant_types')
                    ->label('Allowed Grant Types')
                    ->required()
                    ->options([
                        'authorization_code' => 'Authorization Code',
                        'client_credentials' => 'Client Credentials',
                        'refresh_token' => 'Refresh Token',
                        'password' => 'Password Grant (Legacy)',
                    ])
                    ->default(['authorization_code', 'refresh_token'])
                    ->rules([fn (Get $get): Closure => function (string $attribute, mixed $value, Closure $fail) use ($get): void {
                        if ($get('client_type') === 'public' && array_intersect((array) $value, Application::CONFIDENTIAL_ONLY_GRANTS) !== []) {
                            $fail('A public client cannot use the password or client_credentials grant.');
                        }
                    }])
                    ->columns(2)
                    ->helperText('OAuth 2.0 grant types allowed for this application'),
            ])->columnSpanFull(), // Force full width

            // Row 2: Application Details (left) and Webhook & Settings (right)
            Section::make('Application Details')->schema([
                Select::make('organization_id')
                    ->label('Organization')
                    ->relationship('organization', 'name', fn (Builder $query) => static::scopeToOrganization($query, 'id'))
                    ->visible(fn () => static::canChooseOrganization())
                    ->searchable()
                    ->preload()
                    ->required()
                    ->disabled(fn ($context) => $context === 'edit'),

                TextInput::make('name')->required()->maxLength(255)->helperText('Display name for this application'),

                Toggle::make('is_active')->default(true)->helperText('Inactive applications cannot authenticate users'),
            ])->columnSpan(1),

            Section::make('Webhook & Settings')->schema([
                TextInput::make('webhook_url')
                    ->label('Webhook URL')
                    ->url()
                    ->maxLength(255)
                    ->helperText('Optional webhook endpoint for authentication events'),

                KeyValue::make('settings')->label('Application Settings')->keyLabel('Setting')->valueLabel('Value')->default([
                    'token_lifetime' => 3600,
                    'refresh_token_lifetime' => 2592000,
                    'require_pkce' => true,
                    'allowed_scopes' => ['openid', 'profile', 'email'],
                ])->helperText('Application-specific OAuth and security settings'),
            ])->columnSpan(1),
        ]);
    }

    public static function table(Table $table): Table
    {
        return $table->columns([
            TextColumn::make('name')->searchable()->sortable()->weight('bold'),

            TextColumn::make('organization.name')->label('Organization')->searchable()->sortable()->badge(),

            TextColumn::make('client_id')
                ->label('Client ID')
                ->copyable()
                ->copyMessage('Client ID copied')
                ->limit(20)
                ->tooltip(fn ($record) => $record->client_id),

            IconColumn::make('is_active')->boolean()->sortable()->label('Status'),

            TextColumn::make('users_count')->counts('users')->label('Users')->sortable()->alignCenter(),

            TextColumn::make('allowed_grant_types')->label('Grant Types')->badge(),

            TextColumn::make('webhook_url')
                ->label('Webhook')
                ->formatStateUsing(fn ($state) => $state ? 'Configured' : 'None')
                ->badge()
                ->color(fn ($state) => $state ? 'success' : 'gray'),

            TextColumn::make('created_at')->dateTime()->sortable()->toggleable(isToggledHiddenByDefault: true),

            TextColumn::make('updated_at')->dateTime()->sortable()->toggleable(isToggledHiddenByDefault: true),
        ])->filters([
            SelectFilter::make('organization')->relationship('organization', 'name')->searchable()->preload()->visible(fn () => Filament::auth()->user()->isSuperAdmin()),

            TernaryFilter::make('is_active')->label('Status')->boolean()->trueLabel('Active only')->falseLabel('Inactive only')->native(false),

            Filter::make('has_webhook')->query(fn (Builder $query): Builder => $query->whereNotNull('webhook_url'))->label('Has Webhook'),

            Filter::make('authorization_code_grant')
                ->query(fn (Builder $query): Builder => $query->whereJsonContains('allowed_grant_types', 'authorization_code'))
                ->label('Authorization Code Grant'),
        ])->recordActions([
            ActionGroup::make([
                ViewAction::make(),
                EditAction::make(),
                Action::make('regenerate_secret')
                    ->authorize('update')
                    ->icon('heroicon-o-key')
                    ->color('warning')
                    ->requiresConfirmation()
                    ->modalHeading('Regenerate Client Secret')
                    ->modalDescription('This will generate a new client secret. The old secret stops working immediately and every token issued to this application is revoked.')
                    ->visible(fn (Application $record): bool => ! $record->isPublicClient())
                    ->action(fn (Application $record) => static::notifySecretOnce('Client secret regenerated', $record->regenerateSecret())),
                DeleteAction::make()
                    ->requiresConfirmation()
                    ->modalHeading('Delete Application')
                    ->modalDescription('Are you sure you want to delete this application? All associated tokens will be revoked.'),
            ]),
        ])->toolbarActions([
            BulkActionGroup::make([
                DeleteBulkAction::make()
                    ->authorizeIndividualRecords('delete')
                    ->requiresConfirmation()
                    ->modalHeading('Delete Applications')
                    ->modalDescription('Are you sure you want to delete these applications? All associated tokens will be revoked.'),
                BulkAction::make('activate')->authorizeIndividualRecords('update')->icon('heroicon-o-check-circle')->color('success')->action(function ($records) {
                    $records->each(fn ($record) => $record->update(['is_active' => true]));
                })->deselectRecordsAfterCompletion()->successNotificationTitle('Applications activated successfully'),
                BulkAction::make('deactivate')->authorizeIndividualRecords('update')->icon('heroicon-o-x-circle')->color('danger')->requiresConfirmation()->action(function ($records) {
                    $records->each(fn ($record) => $record->update(['is_active' => false]));
                })->deselectRecordsAfterCompletion()->successNotificationTitle('Applications deactivated successfully'),
            ]),
        ])->defaultSort('created_at', 'desc');
    }

    public static function notifySecretOnce(string $title, ?string $secret): void
    {
        if ($secret === null) {
            return;
        }

        Notification::make()
            ->title($title)
            ->body('Copy this secret now. It will not be shown again.<br><code>'.e($secret).'</code>')
            ->warning()
            ->persistent()
            ->send();
    }

    public static function getRelations(): array
    {
        return [
            UsersRelationManager::class,
        ];
    }

    public static function getPages(): array
    {
        return [
            'index' => ListApplications::route('/'),
            'create' => CreateApplication::route('/create'),
            'view' => ViewApplication::route('/{record}'),
            'edit' => EditApplication::route('/{record}/edit'),
        ];
    }

    public static function getEloquentQuery(): Builder
    {
        return static::scopeToOrganization(parent::getEloquentQuery());
    }

    public static function getNavigationBadge(): ?string
    {
        return static::getEloquentQuery()->count();
    }

    public static function getNavigationBadgeColor(): string|array|null
    {
        return static::getEloquentQuery()->count() > 20 ? 'warning' : 'primary';
    }
}
