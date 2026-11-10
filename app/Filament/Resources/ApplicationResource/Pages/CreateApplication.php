<?php

namespace App\Filament\Resources\ApplicationResource\Pages;

use App\Filament\Concerns\ForcesCallerOrganization;
use App\Filament\Resources\ApplicationResource;
use Filament\Resources\Pages\CreateRecord;

class CreateApplication extends CreateRecord
{
    use ForcesCallerOrganization;

    protected static string $resource = ApplicationResource::class;

    protected function mutateFormDataBeforeCreate(array $data): array
    {
        $data['settings'] = [...($data['settings'] ?? []), 'client_type' => $data['client_type'] ?? 'confidential'];
        unset($data['client_type']);

        return $this->forceCallerOrganization($data);
    }

    protected function afterCreate(): void
    {
        ApplicationResource::notifySecretOnce('Application created', $this->record->plainSecret);
    }

    protected function getRedirectUrl(): string
    {
        return $this->getResource()::getUrl('index');
    }
}
