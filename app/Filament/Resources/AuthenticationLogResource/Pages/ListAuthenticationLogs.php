<?php

namespace App\Filament\Resources\AuthenticationLogResource\Pages;

use App\Filament\Resources\AuthenticationLogResource;
use App\Models\AuthenticationLog;
use Filament\Actions;
use Filament\Notifications\Notification;
use Filament\Resources\Pages\ListRecords;
use Filament\Schemas\Components\Tabs\Tab;
use Illuminate\Database\Eloquent\Builder;

class ListAuthenticationLogs extends ListRecords
{
    protected static string $resource = AuthenticationLogResource::class;

    protected function getHeaderActions(): array
    {
        return [
            Actions\Action::make('clear_old_logs')
                ->label('Clear Old Logs')
                ->icon('heroicon-o-trash')
                ->color('danger')
                ->requiresConfirmation()
                ->modalDescription('This will delete logs older than 90 days.')
                ->action(function () {
                    $count = AuthenticationLog::where('created_at', '<', now()->subDays(90))->delete();
                    Notification::make()
                        ->title('Old logs cleared')
                        ->body("Deleted {$count} log entries older than 90 days.")
                        ->success()
                        ->send();
                })
                ->authorize('deleteAny'),
        ];
    }

    public function getTabs(): array
    {
        return [
            'all' => Tab::make('All Events')
                ->badge(fn () => static::getResource()::getEloquentQuery()->count()),

            'today' => Tab::make('Today')
                ->modifyQueryUsing(fn (Builder $query) => $query->whereDate('created_at', today()))
                ->badge(fn () => static::getResource()::getEloquentQuery()->whereDate('created_at', today())->count()),

            'successful_logins' => Tab::make('Successful Logins')
                ->modifyQueryUsing(fn (Builder $query) => $query->whereIn('event', AuthenticationLog::SUCCESSFUL_SIGN_INS))
                ->badge(fn () => static::getResource()::getEloquentQuery()->whereIn('event', AuthenticationLog::SUCCESSFUL_SIGN_INS)->whereDate('created_at', today())->count()),

            'failed_attempts' => Tab::make('Failed Attempts')
                ->modifyQueryUsing(fn (Builder $query) => $query->whereIn('event', AuthenticationLog::FAILED_SIGN_INS))
                ->badge(fn () => static::getResource()::getEloquentQuery()->whereIn('event', AuthenticationLog::FAILED_SIGN_INS)->whereDate('created_at', today())->count())
                ->badgeColor('danger'),

            'mfa_events' => Tab::make('MFA Events')
                ->modifyQueryUsing(fn (Builder $query) => $query->whereIn('event', ['mfa_challenge', 'mfa_success', 'failed_mfa', 'mfa_verification_failed']))
                ->badge(fn () => static::getResource()::getEloquentQuery()->whereIn('event', ['mfa_challenge', 'mfa_success', 'failed_mfa', 'mfa_verification_failed'])->whereDate('created_at', today())->count()),

            'suspicious' => Tab::make('Suspicious Activity')
                ->modifyQueryUsing(fn (Builder $query) => $query->where('event', 'suspicious_activity'))
                ->badge(fn () => static::getResource()::getEloquentQuery()->where('event', 'suspicious_activity')->count())
                ->badgeColor('warning'),
        ];
    }
}
