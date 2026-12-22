<?php

namespace App\Filament\Resources\RoleResource\RelationManagers;

use App\Services\CacheInvalidationService;
use Filament\Actions\AttachAction;
use Filament\Actions\BulkActionGroup;
use Filament\Actions\DetachAction;
use Filament\Actions\DetachBulkAction;
use Filament\Forms\Components\TextInput;
use Filament\Resources\RelationManagers\RelationManager;
use Filament\Schemas\Schema;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Table;
use Illuminate\Support\Facades\Gate;

class PermissionsRelationManager extends RelationManager
{
    protected static string $relationship = 'permissions';

    protected static ?string $recordTitleAttribute = 'name';

    /**
     * @throws \Throwable
     */
    public function form(Schema $schema): Schema
    {
        return $schema
            ->schema([
                TextInput::make('name')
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
            ->columns([
                TextColumn::make('name')
                    ->searchable()
                    ->sortable()
                    ->weight('bold')
                    ->badge()
                    ->color('success'),

                TextColumn::make('guard_name')
                    ->badge()
                    ->color('gray'),

                TextColumn::make('category')
                    ->label('Category')
                    ->formatStateUsing(function ($record) {
                        $parts = explode(' ', $record->name);

                        return ucfirst($parts[1] ?? 'general');
                    })
                    ->badge()
                    ->color('info'),

                TextColumn::make('created_at')
                    ->dateTime()
                    ->sortable(),
            ])
            ->filters([
                SelectFilter::make('guard_name')
                    ->options([
                        'web' => 'Web',
                        'api' => 'API',
                    ]),
            ])
            ->headerActions([
                AttachAction::make()->after($dropCachedAnswers)->authorize(fn (): bool => Gate::allows('update', $this->getOwnerRecord()))
                    ->preloadRecordSelect()
                    ->multiple(),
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
            ])
            ->defaultSort('name');
    }
}
