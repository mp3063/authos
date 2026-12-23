<?php

namespace App\Filament\Pages\Auth;

use App\Filament\Pages\Auth\Concerns\HasSocialLoginButtons;
use App\Models\Organization;
use App\Rules\MemberPassword;
use Filament\Auth\Pages\Register as BaseRegister;
use Filament\Forms\Components\Select;
use Filament\Forms\Components\TextInput;
use Filament\Schemas\Components\Component;
use Filament\Schemas\Components\Html;
use Filament\Schemas\Components\RenderHook;
use Filament\Schemas\Components\Utilities\Get;
use Filament\Schemas\Schema;
use Filament\View\PanelsRenderHook;

class Register extends BaseRegister
{
    use HasSocialLoginButtons;

    public function form(Schema $schema): Schema
    {
        return $schema
            ->components([
                $this->getOrganizationFormComponent(),
                $this->getNameFormComponent(),
                $this->getEmailFormComponent(),
                $this->getPasswordFormComponent(),
                $this->getPasswordConfirmationFormComponent(),
            ]);
    }

    /**
     * @throws \Throwable
     */
    protected function getOrganizationFormComponent(): Select
    {
        return Select::make('organization_id')
            ->label('Organization')
            ->options(
                Organization::where('is_active', true)
                    ->get()
                    ->filter(fn (Organization $organization): bool => $organization->allowsRegistration())
                    ->pluck('name', 'id')
                    ->toArray()
            )
            ->searchable()
            ->placeholder('Select an organization')
            ->required()
            ->helperText('Choose the organization you want to join.');
    }

    protected function getPasswordFormComponent(): Component
    {
        /** @var TextInput $password */
        $password = parent::getPasswordFormComponent();

        return $password->rules(fn (Get $get): array => MemberPassword::lengthRules(Organization::find((int) $get('organization_id'))));
    }

    public function content(Schema $schema): Schema
    {
        return $schema
            ->components([
                RenderHook::make(PanelsRenderHook::AUTH_REGISTER_FORM_BEFORE),
                $this->getFormContentComponent(),
                RenderHook::make(PanelsRenderHook::AUTH_REGISTER_FORM_AFTER),
                Html::make($this->renderSocialButtons('Sign up with')),
            ]);
    }
}
