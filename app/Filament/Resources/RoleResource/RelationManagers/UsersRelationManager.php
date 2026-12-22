<?php

namespace App\Filament\Resources\RoleResource\RelationManagers;

use App\Filament\Concerns\ScopesToOrganization;
use App\Models\User;
use App\Services\CacheInvalidationService;
use App\Services\UserRoleService;
use Filament\Actions\AttachAction;
use Filament\Actions\BulkActionGroup;
use Filament\Actions\DetachAction;
use Filament\Actions\DetachBulkAction;
use Filament\Forms;
use Filament\Resources\RelationManagers\RelationManager;
use Filament\Schemas\Schema;
use Filament\Tables;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Gate;

class UsersRelationManager extends RelationManager
{
    use ScopesToOrganization;

    protected static string $relationship = 'users';

    protected static ?string $recordTitleAttribute = 'name';

    /**
     * @throws \Throwable
     */
    public function form(Schema $schema): Schema
    {
        return $schema
            ->schema([
                Forms\Components\TextInput::make('name')
                    ->required()
                    ->maxLength(255),
            ]);
    }

    /**
     * @throws \Throwable
     */
    public function table(Table $table): Table
    {
        $dropCachedAnswers = fn () => app(CacheInvalidationService::class)->invalidateDefinitionCaches($this->getOwnerRecord()->getAttribute('organization_id'));

        return $table
            ->recordTitleAttribute('name')
            ->modifyQueryUsing(fn (Builder $query): Builder => static::scopeToOrganization($query))
            ->columns([
                Tables\Columns\TextColumn::make('name')
                    ->searchable()
                    ->sortable()
                    ->weight('bold'),

                Tables\Columns\TextColumn::make('email')
                    ->searchable()
                    ->sortable()
                    ->copyable(),

                Tables\Columns\IconColumn::make('email_verified_at')
                    ->label('Verified')
                    ->boolean()
                    ->getStateUsing(fn ($record) => ! is_null($record->email_verified_at)),

                Tables\Columns\IconColumn::make('mfa_enabled')
                    ->label('MFA')
                    ->boolean()
                    ->getStateUsing(fn ($record) => $record->hasMfaEnabled()),

                Tables\Columns\TextColumn::make('created_at')
                    ->dateTime()
                    ->sortable(),
            ])
            ->filters([

            ])
            ->headerActions([
                AttachAction::make()->using(fn (User $record): bool => app(UserRoleService::class)->assignRole($record, (string) $this->getOwnerRecord()->getKey()))->authorize(fn (): bool => Gate::allows('update', $this->getOwnerRecord()))
                    ->preloadRecordSelect()
                    ->recordSelectOptionsQuery(fn (Builder $query) => static::scopeToOrganization($query)->when(
                        $this->getOwnerRecord()->getAttribute('organization_id'),
                        fn (Builder $users, int $organizationId) => $users->where('users.organization_id', $organizationId),
                    )),
            ])
            ->recordActions([
                DetachAction::make()->after($dropCachedAnswers)->authorize(fn (): bool => Gate::allows('update', $this->getOwnerRecord())),
            ])
            ->toolbarActions([
                BulkActionGroup::make([
                    DetachBulkAction::make()
                        ->after($dropCachedAnswers)
                        ->authorize(fn (): bool => Gate::allows('update', $this->getOwnerRecord()))
                        ->authorizeIndividualRecords(fn (): bool => Gate::allows('update', $this->getOwnerRecord())),
                ]),
            ]);
    }
}
