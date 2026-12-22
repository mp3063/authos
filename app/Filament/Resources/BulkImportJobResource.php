<?php

namespace App\Filament\Resources;

use App\Filament\Concerns\ScopesToOrganization;
use App\Filament\Resources\BulkImportJobResource\Pages\ListBulkImportJobs;
use App\Filament\Resources\BulkImportJobResource\Pages\ViewBulkImportJob;
use App\Models\BulkImportJob;
use App\Models\Organization;
use App\Models\User;
use App\Services\BulkImport\BulkImportService;
use BackedEnum;
use Filament\Actions\Action;
use Filament\Actions\ViewAction;
use Filament\Facades\Filament;
use Filament\Notifications\Notification;
use Filament\Resources\Resource;
use Filament\Schemas\Schema;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Builder;
use RuntimeException;
use UnitEnum;

class BulkImportJobResource extends Resource
{
    use ScopesToOrganization;

    protected static ?string $model = BulkImportJob::class;

    protected static string|BackedEnum|null $navigationIcon = null;

    protected static string|UnitEnum|null $navigationGroup = 'System';

    protected static ?int $navigationSort = 2;

    protected static ?string $navigationLabel = 'Import/Export Jobs';

    protected static ?string $modelLabel = 'Import/Export Job';

    protected static ?string $pluralModelLabel = 'Import/Export Jobs';

    public static function canCreate(): bool
    {
        return false;
    }

    /**
     * @throws \Throwable
     */
    public static function form(Schema $schema): Schema
    {
        return $schema->schema([
            // This resource is read-only, no form needed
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
            ->defaultSort('created_at', 'desc')
            ->poll('15s')
            ->striped();
    }

    private static function tableColumns(): array
    {
        return [
            TextColumn::make('id')
                ->label('ID')
                ->sortable(),

            TextColumn::make('type')
                ->badge()
                ->color(fn (string $state): string => match ($state) {
                    'import' => 'primary',
                    'export' => 'success',
                    'users' => 'info',
                    default => 'gray',
                })
                ->formatStateUsing(fn (string $state): string => ucfirst($state))
                ->sortable(),

            TextColumn::make('status')
                ->badge()
                ->color(fn (string $state): string => match ($state) {
                    'pending' => 'warning',
                    'processing' => 'info',
                    'completed' => 'success',
                    'completed_with_errors' => 'warning',
                    'failed' => 'danger',
                    'cancelled' => 'gray',
                    default => 'gray',
                })
                ->formatStateUsing(fn (string $state): string => ucwords(str_replace('_', ' ', $state)))
                ->sortable(),

            TextColumn::make('organization.name')
                ->label('Organization')
                ->badge()
                ->searchable()
                ->sortable(),

            TextColumn::make('total_records')
                ->label('Total')
                ->numeric()
                ->sortable(),

            TextColumn::make('processed_records')
                ->label('Processed')
                ->numeric()
                ->sortable(),

            TextColumn::make('successful_records')
                ->label('Successful')
                ->numeric()
                ->sortable()
                ->color('success'),

            TextColumn::make('failed_records')
                ->label('Failed')
                ->numeric()
                ->sortable()
                ->color('danger'),

            TextColumn::make('progress')
                ->label('Progress')
                ->state(fn (BulkImportJob $record): string => $record->getProgressPercentage().'%')
                ->color(fn (BulkImportJob $record): string => match (true) {
                    $record->getProgressPercentage() >= 100 => 'success',
                    $record->getProgressPercentage() >= 50 => 'info',
                    $record->getProgressPercentage() > 0 => 'warning',
                    default => 'gray',
                })
                ->badge(),

            TextColumn::make('file_format')
                ->label('Format')
                ->badge()
                ->formatStateUsing(fn (?string $state): string => $state ? strtoupper($state) : 'N/A')
                ->color('info'),

            TextColumn::make('started_at')
                ->dateTime()
                ->sortable()
                ->toggleable(),

            TextColumn::make('completed_at')
                ->dateTime()
                ->sortable()
                ->toggleable(),

            TextColumn::make('created_at')
                ->dateTime()
                ->sortable()
                ->toggleable(isToggledHiddenByDefault: true),
        ];
    }

    private static function tableFilters(): array
    {
        return [
            SelectFilter::make('status')
                ->options([
                    'pending' => 'Pending',
                    'processing' => 'Processing',
                    'completed' => 'Completed',
                    'completed_with_errors' => 'Completed with Errors',
                    'failed' => 'Failed',
                    'cancelled' => 'Cancelled',
                ]),

            SelectFilter::make('type')
                ->options([
                    'import' => 'Import',
                    'export' => 'Export',
                    'users' => 'Users',
                ]),

            SelectFilter::make('organization_id')
                ->label('Organization')
                ->options(fn () => Organization::pluck('name', 'id')->toArray())
                ->visible(fn (): bool => static::isSuperAdmin())
                ->searchable(),
        ];
    }

    private static function tableRecordActions(): array
    {
        return [
            ViewAction::make(),

            Action::make('retry')
                ->authorize('update')
                ->label('Retry')
                ->icon('heroicon-o-arrow-path')
                ->color('info')
                ->requiresConfirmation()
                ->modalHeading('Retry Job')
                ->modalDescription('Are you sure you want to retry this failed job? It starts again from the first row.')
                ->visible(fn (BulkImportJob $record): bool => $record->hasFailed())
                ->action(fn (BulkImportJob $record) => static::retryJob($record)),

            Action::make('cancel')
                ->authorize('update')
                ->label('Cancel')
                ->icon('heroicon-o-x-circle')
                ->color('danger')
                ->requiresConfirmation()
                ->modalHeading('Cancel Job')
                ->modalDescription('Are you sure you want to cancel this job? This action cannot be undone.')
                ->visible(fn (BulkImportJob $record): bool => $record->isInProgress())
                ->action(fn (BulkImportJob $record) => static::cancelJob($record)),
        ];
    }

    public static function retryJob(BulkImportJob $record): void
    {
        $service = app(BulkImportService::class);
        $denial = $service->retryDenial($record);

        if ($denial !== null) {
            Notification::make()->title('Job not retried')->body($denial)->warning()->send();

            return;
        }

        try {
            $service->retry($record);
        } catch (RuntimeException) {
            Notification::make()->title('Job not retried')->body('Only failed jobs can be retried.')->warning()->send();

            return;
        }

        Notification::make()
            ->title('Job queued for retry')
            ->body("Job #{$record->id} has been queued again.")
            ->success()
            ->send();
    }

    public static function cancelJob(BulkImportJob $record): void
    {
        $cancelled = app(BulkImportService::class)->cancel($record);

        Notification::make()
            ->title($cancelled ? 'Job cancelled' : 'Job not cancelled')
            ->body($cancelled ? "Job #{$record->id} has been cancelled." : 'The job has already finished.')
            ->status($cancelled ? 'success' : 'warning')
            ->send();
    }

    public static function getPages(): array
    {
        return [
            'index' => ListBulkImportJobs::route('/'),
            'view' => ViewBulkImportJob::route('/{record}'),
        ];
    }

    public static function getNavigationBadge(): ?string
    {
        try {
            $count = static::getEloquentQuery()->where('status', BulkImportJob::STATUS_PROCESSING)->count();

            return $count > 0 ? (string) $count : null;
        } catch (\Exception) {
            return null;
        }
    }

    public static function getNavigationBadgeColor(): string|array|null
    {
        return 'info';
    }

    public static function getEloquentQuery(): Builder
    {
        return static::scopeToOrganization(parent::getEloquentQuery()->with(['organization', 'createdBy']));
    }

    protected static function isSuperAdmin(): bool
    {
        /** @var User|null $user */
        $user = Filament::auth()->user();

        return $user && $user->isSuperAdmin();
    }
}
