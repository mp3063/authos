<?php

namespace App\Filament\Resources\OrganizationResource\Pages;

use App\Filament\Resources\OrganizationResource;
use App\Models\Organization;
use Filament\Actions;
use Filament\Resources\Pages\EditRecord;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Arr;
use Livewire\Attributes\Locked;

class EditOrganization extends EditRecord
{
    protected static string $resource = OrganizationResource::class;

    /** @var array<string, mixed> */
    #[Locked]
    public array $loadedSettings = [];

    protected function getHeaderActions(): array
    {
        return [
            Actions\ViewAction::make(),
            Actions\DeleteAction::make(),
        ];
    }

    protected function mutateFormDataBeforeFill(array $data): array
    {
        $this->loadedSettings = (array) ($data['settings'] ?? []);

        return $data;
    }

    protected function handleRecordUpdate(Model $record, array $data): Model
    {
        if (! $record instanceof Organization || ! is_array($data['settings'] ?? null)) {
            return parent::handleRecordUpdate($record, $data);
        }

        $sent = $data['settings'];
        $removed = array_diff_key($this->loadedSettings, $sent);
        $changed = array_filter(
            $sent,
            fn (mixed $value, int|string $key): bool => ! array_key_exists($key, $this->loadedSettings) || $this->loadedSettings[$key] !== $value,
            ARRAY_FILTER_USE_BOTH,
        );

        $record->changeSettings(
            fn (array $stored): array => array_replace(array_diff_key($stored, $removed), $changed),
            Arr::except($data, 'settings'),
        );

        return $record;
    }

    protected function getRedirectUrl(): string
    {
        return $this->getResource()::getUrl('index');
    }
}
