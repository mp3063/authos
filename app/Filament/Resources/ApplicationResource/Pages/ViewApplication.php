<?php

namespace App\Filament\Resources\ApplicationResource\Pages;

use App\Filament\Resources\ApplicationResource;
use Filament\Actions;
use Filament\Actions\Action;
use Filament\Resources\Pages\ViewRecord;

class ViewApplication extends ViewRecord
{
    protected static string $resource = ApplicationResource::class;

    protected function getHeaderActions(): array
    {
        return [
            Actions\EditAction::make(),

            Action::make('regenerate_secret')
                ->authorize('update')
                ->label('Regenerate Secret')
                ->icon('heroicon-o-arrow-path')
                ->color('warning')
                ->requiresConfirmation()
                ->modalDescription('This will generate a new client secret. The old secret stops working immediately and every token issued to this application is revoked.')
                ->visible(fn ($record): bool => ! $record->isPublicClient())
                ->action(fn ($record) => ApplicationResource::notifySecretOnce('Client secret regenerated', $record->regenerateSecret())),
        ];
    }
}
