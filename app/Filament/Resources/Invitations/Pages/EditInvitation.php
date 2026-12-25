<?php

namespace App\Filament\Resources\Invitations\Pages;

use App\Filament\Resources\Invitations\InvitationResource;
use App\Models\Invitation;
use App\Models\User;
use App\Services\InvitationService;
use App\Services\UserRoleService;
use Filament\Actions\DeleteAction;
use Filament\Facades\Filament;
use Filament\Resources\Pages\EditRecord;
use Illuminate\Validation\ValidationException;

class EditInvitation extends EditRecord
{
    protected static string $resource = InvitationResource::class;

    protected function getHeaderActions(): array
    {
        return [
            DeleteAction::make(),
        ];
    }

    protected function mutateFormDataBeforeSave(array $data): array
    {
        $invitation = $this->getRecord();
        $editor = Filament::auth()->user();

        if (! $invitation instanceof Invitation || ! $editor instanceof User) {
            return $data;
        }

        if (strcasecmp($data['role'] ?? $invitation->role, $invitation->role) === 0) {
            return [...$data, 'role' => $invitation->role];
        }

        if (! app(UserRoleService::class)->canGrantRoleNamed($editor, $invitation->organization_id, $data['role'])) {
            throw ValidationException::withMessages(['data.role' => 'You cannot invite users with this role.']);
        }

        return [...$data, 'inviter_id' => $editor->id];
    }

    protected function afterSave(): void
    {
        $invitation = $this->getRecord();

        if (! $invitation instanceof Invitation || ! $invitation->wasChanged('role')) {
            return;
        }

        $invitation->isPending()
            ? app(InvitationService::class)->replaceLink($invitation->unsetRelation('inviter'))
            : $invitation->generateNewToken();
    }
}
