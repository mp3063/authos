<?php

namespace App\Filament\Resources\ApplicationResource\Pages;

use App\Filament\Resources\ApplicationResource;
use Filament\Actions;
use Filament\Actions\Action;
use Filament\Notifications\Notification;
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
                ->modalDescription('This will generate a new client secret. The old secret will stop working immediately; existing tokens stay valid.')
                ->visible(fn ($record): bool => ! $record->isPublicClient())
                ->action(fn ($record) => $record->regenerateSecret())
                ->after(
                    fn () => Notification::make()
                        ->title('Client secret regenerated successfully')
                        ->warning()
                        ->send()
                ),
        ];
    }
}
