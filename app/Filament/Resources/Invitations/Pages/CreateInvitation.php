<?php

namespace App\Filament\Resources\Invitations\Pages;

use App\Filament\Concerns\ForcesCallerOrganization;
use App\Filament\Resources\Invitations\InvitationResource;
use App\Models\Invitation;
use App\Models\User;
use App\Services\InvitationService;
use Filament\Facades\Filament;
use Filament\Resources\Pages\CreateRecord;
use Illuminate\Support\Arr;
use Illuminate\Validation\ValidationException;

class CreateInvitation extends CreateRecord
{
    use ForcesCallerOrganization;

    protected static string $resource = InvitationResource::class;

    protected function mutateFormDataBeforeCreate(array $data): array
    {
        return $this->forceCallerOrganization($data);
    }

    protected function handleRecordCreation(array $data): Invitation
    {
        /** @var User $inviter */
        $inviter = Filament::auth()->user();

        try {
            return app(InvitationService::class)->sendInvitation((int) $data['organization_id'], $data['email'], $inviter, $data['role'], preventDuplicates: true, expiresAt: $data['expires_at']);
        } catch (ValidationException $exception) {
            throw ValidationException::withMessages(Arr::prependKeysWith($exception->errors(), 'data.'));
        }
    }
}
