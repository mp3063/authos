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

    /** @var array<string, mixed> */
    #[Locked]
    public array $loadedAttributes = [];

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
        $this->loadedAttributes = Arr::only($data, ['name', 'slug', 'is_active']);

        return $data;
    }

    protected function handleRecordUpdate(Model $record, array $data): Model
    {
        $data = $this->changed($data, $this->loadedAttributes);

        if (! $record instanceof Organization || ! is_array($data['settings'] ?? null)) {
            return parent::handleRecordUpdate($record, $data);
        }

        $sent = $data['settings'];
        $removed = array_diff_key($this->loadedSettings, $sent);
        $changed = $this->changed($sent, $this->loadedSettings);

        $record->changeSettings(
            fn (array $stored): array => array_replace(array_diff_key($stored, $removed), $changed),
            Arr::except($data, 'settings'),
        );

        return $record;
    }

    /**
     * @param  array<string, mixed>  $sent
     * @param  array<string, mixed>  $loaded
     * @return array<string, mixed>
     */
    private function changed(array $sent, array $loaded): array
    {
        return array_filter(
            $sent,
            fn (mixed $value, int|string $key): bool => ! array_key_exists($key, $loaded) || $loaded[$key] !== $value,
            ARRAY_FILTER_USE_BOTH,
        );
    }

    protected function getRedirectUrl(): string
    {
        return $this->getResource()::getUrl('index');
    }
}
