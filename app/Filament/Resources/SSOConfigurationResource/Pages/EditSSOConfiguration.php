<?php

namespace App\Filament\Resources\SSOConfigurationResource\Pages;

use App\Filament\Resources\SSOConfigurationResource;
use App\Models\SSOConfiguration;
use Filament\Actions;
use Filament\Resources\Pages\EditRecord;

class EditSSOConfiguration extends EditRecord
{
    protected static string $resource = SSOConfigurationResource::class;

    protected function getHeaderActions(): array
    {
        return [
            Actions\ViewAction::make(),
            Actions\DeleteAction::make(),
        ];
    }

    protected function getRedirectUrl(): string
    {
        return $this->getResource()::getUrl('view', ['record' => $this->getRecord()]);
    }

    protected function mutateFormDataBeforeFill(array $data): array
    {
        if ($data['provider'] === 'oidc') {
            $data['oidc_configuration'] = $data['configuration'] ?? [];
            $data['configuration'] = [];
        }

        return $data;
    }

    protected function mutateFormDataBeforeSave(array $data): array
    {
        /** @var SSOConfiguration $configuration */
        $configuration = $this->getRecord();

        return SSOConfigurationResource::toRecordData($data, $configuration);
    }
}
