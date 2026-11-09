<?php

namespace App\Filament\Resources\ApplicationResource\Pages;

use App\Filament\Resources\ApplicationResource;
use Filament\Actions;
use Filament\Resources\Pages\EditRecord;

class EditApplication extends EditRecord
{
    protected static string $resource = ApplicationResource::class;

    protected function getHeaderActions(): array
    {
        return [
            Actions\ViewAction::make(),
            Actions\DeleteAction::make(),
        ];
    }

    protected function mutateFormDataBeforeFill(array $data): array
    {
        $data['client_type'] = $data['settings']['client_type'] ?? 'confidential';
        unset($data['settings']['client_type']);

        return $data;
    }

    protected function mutateFormDataBeforeSave(array $data): array
    {
        $data['settings'] = [...($data['settings'] ?? []), 'client_type' => $this->record->settings['client_type'] ?? 'confidential'];
        unset($data['client_type']);

        return $data;
    }

    protected function getRedirectUrl(): string
    {
        return $this->getResource()::getUrl('index');
    }
}
