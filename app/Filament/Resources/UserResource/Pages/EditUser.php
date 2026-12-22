<?php

namespace App\Filament\Resources\UserResource\Pages;

use App\Filament\Concerns\DeletesReplacedUploads;
use App\Filament\Resources\UserResource;
use Filament\Actions;
use Filament\Resources\Pages\EditRecord;
use Illuminate\Support\Str;

class EditUser extends EditRecord
{
    use DeletesReplacedUploads;

    protected static string $resource = UserResource::class;

    protected function uploadDirectories(): array
    {
        return ['avatar' => 'avatars'];
    }

    protected function mutateFormDataBeforeSave(array $data): array
    {
        if (blank($data['avatar'] ?? null) && Str::startsWith((string) $this->getRecord()->getAttribute('avatar'), ['http://', 'https://'])) {
            unset($data['avatar']);
        }

        return $data;
    }

    protected function getHeaderActions(): array
    {
        return [
            Actions\ViewAction::make(),
            Actions\DeleteAction::make(),
        ];
    }

    protected function getRedirectUrl(): string
    {
        return $this->getResource()::getUrl('index');
    }
}
