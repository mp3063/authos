<?php

namespace App\Filament\Widgets;

use App\Models\Invitation;
use App\Models\User;
use App\Services\InvitationService;
use Filament\Actions\Action;
use Filament\Actions\BulkAction;
use Filament\Facades\Filament;
use Filament\Notifications\Notification;
use Filament\Support\Enums\TextSize;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Table;
use Filament\Widgets\TableWidget as BaseWidget;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Support\Js;
use Illuminate\Validation\ValidationException;

class PendingInvitationsWidget extends BaseWidget
{
    protected static ?string $heading = 'Pending Invitations';

    protected static ?int $sort = 4;

    protected int|string|array $columnSpan = 'full';

    protected static bool $isLazy = false;

    public static function canView(): bool
    {
        $user = Filament::auth()->user();

        return $user?->organization_id !== null && $user->hasOrganizationPermission('users.create');
    }

    public function table(Table $table): Table
    {
        $user = Filament::auth()->user();

        if (! static::canView()) {
            return $table->query(Invitation::whereRaw('1 = 0'));
        }

        $organizationId = $user->organization_id;

        return $table
            ->query(
                Invitation::query()
                    ->with(['organization', 'inviter', 'acceptor'])
                    ->where('organization_id', $organizationId)
                    ->pending()
                    ->latest()
            )
            ->columns($this->tableColumns($user))
            ->filters($this->tableFilters())
            ->recordActions($this->tableRecordActions())
            ->toolbarActions($this->tableToolbarActions())
            ->defaultSort('created_at', 'desc')
            ->striped()
            ->paginated([10, 25, 50])
            ->defaultPaginationPageOption(10)
            ->poll('30s')
            ->emptyStateHeading('No Pending Invitations')
            ->emptyStateDescription('All invitations have been accepted or have expired.')
            ->emptyStateIcon('heroicon-o-envelope');
    }

    private function tableColumns(User $user): array
    {
        return [
            TextColumn::make('email')
                ->label('Email Address')
                ->searchable()
                ->sortable()
                ->copyable()
                ->icon('heroicon-o-envelope')
                ->weight('medium'),

            TextColumn::make('role')
                ->label('Role')
                ->badge()
                ->color(fn ($state) => match ($state) {
                    'super-admin' => 'danger',
                    'organization-admin' => 'warning',
                    'application-admin' => 'info',
                    'user' => 'success',
                    default => 'gray'
                }),

            TextColumn::make('inviter.name')
                ->label('Invited By')
                ->placeholder('System')
                ->url(fn ($record) => $record->inviter && $user->can('viewAny', User::class) ?
                    route('filament.admin.resources.users.view', $record->inviter->id) : null)
                ->color('primary'),

            TextColumn::make('created_at')
                ->label('Sent')
                ->dateTime('M d, H:i')
                ->sortable()
                ->since()
                ->tooltip(fn ($record) => $record->created_at->format('F j, Y \a\t g:i A')),

            TextColumn::make('expires_at')
                ->label('Expires')
                ->dateTime('M d, H:i')
                ->sortable()
                ->color(fn ($record) => $record->expires_at->isPast() ? 'danger' :
                    ($record->expires_at->diffInDays() <= 1 ? 'warning' : 'success'))
                ->formatStateUsing(function ($record) {
                    if ($record->expires_at->isPast()) {
                        return 'Expired';
                    }

                    return $record->expires_at->diffForHumans();
                }),

            TextColumn::make('status')
                ->label('Status')
                ->badge()
                ->formatStateUsing(function ($record) {
                    if ($record->isExpired()) {
                        return 'Expired';
                    } elseif ($record->isPending()) {
                        return 'Pending';
                    } else {
                        return 'Unknown';
                    }
                })
                ->color(fn ($record) => $record->isExpired() ? 'danger' : 'warning'),

            TextColumn::make('actions_summary')
                ->label('Quick Info')
                ->formatStateUsing(function ($record) {
                    $info = [];

                    if ($record->metadata && isset($record->metadata['reminder_count'])) {
                        $info[] = $record->metadata['reminder_count'].' reminders';
                    }

                    if ($record->expires_at->diffInDays() <= 1 && ! $record->expires_at->isPast()) {
                        $info[] = 'Expires soon';
                    }

                    return implode(' • ', $info) ?: 'New invitation';
                })
                ->color('gray')
                ->size(TextSize::ExtraSmall),
        ];
    }

    private function tableFilters(): array
    {
        return [
            SelectFilter::make('role')
                ->options([
                    'super-admin' => 'Super Admin',
                    'organization-admin' => 'Organization Admin',
                    'application-admin' => 'Application Admin',
                    'user' => 'User',
                ])
                ->multiple(),
        ];
    }

    private function tableRecordActions(): array
    {
        return [
            Action::make('resend')
                ->authorize('update')
                ->icon('heroicon-o-paper-airplane')
                ->color('primary')
                ->tooltip('Resend Invitation')
                ->action(function ($record) {
                    $this->resendInvitation($record);
                })
                ->requiresConfirmation()
                ->modalHeading('Resend Invitation')
                ->modalDescription(fn ($record) => "Resend the invitation to {$record->email}?")
                ->modalSubmitActionLabel('Resend'),

            Action::make('extend')
                ->authorize('update')
                ->icon('heroicon-o-clock')
                ->color('warning')
                ->tooltip('Extend Expiry')
                ->action(function ($record) {
                    $record->extend(7); // Extend by 7 days

                    Notification::make()
                        ->title('Invitation Extended')
                        ->body("Extended invitation for {$record->email} by 7 days.")
                        ->success()
                        ->send();
                })
                ->requiresConfirmation()
                ->modalHeading('Extend Invitation')
                ->modalDescription(fn ($record) => "Extend the invitation for {$record->email} by 7 days?")
                ->modalSubmitActionLabel('Extend'),

            Action::make('copy_link')
                ->authorize('update')
                ->visible(fn (Invitation $record): bool => $record->inviter_id === Filament::auth()->id())
                ->icon('heroicon-o-link')
                ->color('gray')
                ->tooltip('Copy Invitation Link')
                ->action(function ($record) {
                    Notification::make()
                        ->title('Invitation link')
                        ->body($record->getInvitationUrl())
                        ->success()
                        ->persistent()
                        ->send();

                    $this->js('window.navigator.clipboard?.writeText('.Js::from($record->getInvitationUrl()).')');
                }),

            Action::make('cancel')
                ->authorize('delete')
                ->icon('heroicon-o-x-mark')
                ->color('danger')
                ->tooltip('Cancel Invitation')
                ->action(function ($record) {
                    $record->delete();

                    Notification::make()
                        ->title('Invitation Cancelled')
                        ->body("Cancelled invitation for {$record->email}.")
                        ->success()
                        ->send();
                })
                ->requiresConfirmation()
                ->modalHeading('Cancel Invitation')
                ->modalDescription(fn ($record) => "Are you sure you want to cancel the invitation for {$record->email}?")
                ->modalSubmitActionLabel('Cancel Invitation'),
        ];
    }

    private function tableToolbarActions(): array
    {
        return [
            BulkAction::make('resend_selected')
                ->authorizeIndividualRecords('update')
                ->label('Resend Selected')
                ->icon('heroicon-o-paper-airplane')
                ->color('primary')
                ->action(function (Collection $records) {
                    $count = 0;
                    foreach ($records as $record) {
                        if ($record->isPending()) {
                            $this->resendInvitation($record);
                            $count++;
                        }
                    }

                    Notification::make()
                        ->title('Invitations Resent')
                        ->body("Resent {$count} invitation(s).")
                        ->success()
                        ->send();
                })
                ->requiresConfirmation()
                ->modalHeading('Resend Invitations')
                ->modalDescription('Resend all selected pending invitations?'),

            BulkAction::make('extend_selected')
                ->authorizeIndividualRecords('update')
                ->label('Extend Selected')
                ->icon('heroicon-o-clock')
                ->color('warning')
                ->action(function (Collection $records) {
                    $count = 0;
                    foreach ($records as $record) {
                        if ($record->isPending()) {
                            $record->extend(7);
                            $count++;
                        }
                    }

                    Notification::make()
                        ->title('Invitations Extended')
                        ->body("Extended {$count} invitation(s) by 7 days.")
                        ->success()
                        ->send();
                })
                ->requiresConfirmation()
                ->modalHeading('Extend Invitations')
                ->modalDescription('Extend all selected invitations by 7 days?'),

            BulkAction::make('cancel_selected')
                ->authorizeIndividualRecords('delete')
                ->label('Cancel Selected')
                ->icon('heroicon-o-x-mark')
                ->color('danger')
                ->action(function (Collection $records) {
                    $count = $records->count();
                    foreach ($records as $record) {
                        $record->delete();
                    }

                    Notification::make()
                        ->title('Invitations Cancelled')
                        ->body("Cancelled {$count} invitation(s).")
                        ->success()
                        ->send();
                })
                ->requiresConfirmation()
                ->modalHeading('Cancel Invitations')
                ->modalDescription('Are you sure you want to cancel all selected invitations?'),
        ];
    }

    protected function resendInvitation(Invitation $invitation): void
    {
        if (! $invitation->isPending()) {
            Notification::make()
                ->title('Cannot Resend')
                ->body('This invitation is no longer pending.')
                ->danger()
                ->send();

            return;
        }

        try {
            // Update reminder count in metadata
            $metadata = $invitation->metadata ?? [];
            $metadata['reminder_count'] = ($metadata['reminder_count'] ?? 0) + 1;
            $metadata['last_reminder_at'] = now()->toISOString();

            $invitation->update(['metadata' => $metadata]);

            app(InvitationService::class)->resendInvitation($invitation->id, Filament::auth()->user());

            Notification::make()
                ->title('Invitation Resent')
                ->body("Resent invitation to {$invitation->email}.")
                ->success()
                ->send();

        } catch (\Exception $e) {
            Notification::make()
                ->title('Failed to Resend')
                ->body($e instanceof ValidationException ? $e->getMessage() : 'There was an error resending the invitation.')
                ->danger()
                ->send();
        }
    }

    public function getTableHeading(): ?string
    {
        $user = Filament::auth()->user();

        if (! static::canView()) {
            return 'Access Restricted';
        }

        $count = Invitation::where('organization_id', $user->organization_id)
            ->pending()
            ->count();

        return "Pending Invitations ({$count})";
    }

    protected function getTableDescription(): ?string
    {
        $user = Filament::auth()->user();

        if (! static::canView()) {
            return 'You need permission to manage invitations.';
        }

        $orgName = $user->organization?->name;

        return $orgName ? "Manage pending invitations for {$orgName}" : 'Manage pending invitations';
    }

    protected ?string $pollingInterval = '30s';
}
