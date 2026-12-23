<?php

namespace App\Filament\Pages\Auth;

use App\Filament\Pages\Auth\Concerns\HasSocialLoginButtons;
use App\Models\Organization;
use App\Models\User;
use App\Models\UserConsent;
use App\Rules\MemberPassword;
use App\Services\Compliance\ConsentTrackingService;
use App\Services\DefaultRoleAssigner;
use Filament\Auth\Http\Responses\Contracts\RegistrationResponse;
use Filament\Auth\Pages\Register as BaseRegister;
use Filament\Facades\Filament;
use Filament\Forms\Components\Checkbox;
use Filament\Forms\Components\Select;
use Filament\Forms\Components\TextInput;
use Filament\Notifications\Notification;
use Filament\Schemas\Components\Component;
use Filament\Schemas\Components\Html;
use Filament\Schemas\Components\RenderHook;
use Filament\Schemas\Components\Utilities\Get;
use Filament\Schemas\Schema;
use Filament\Support\Components\Attributes\Exposed;
use Filament\View\PanelsRenderHook;

class Register extends BaseRegister
{
    use HasSocialLoginButtons;

    protected ?bool $hasDatabaseTransactions = true;

    public function form(Schema $schema): Schema
    {
        return $schema
            ->components([
                $this->getOrganizationFormComponent(),
                $this->getNameFormComponent(),
                $this->getEmailFormComponent(),
                $this->getPasswordFormComponent(),
                $this->getPasswordConfirmationFormComponent(),
                $this->getTermsFormComponent(),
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

    protected function getTermsFormComponent(): Checkbox
    {
        return Checkbox::make('terms_accepted')
            ->label('I accept the terms of service')
            ->accepted()
            ->validationMessages(['accepted' => 'Accept the terms of service to create an account.'])
            ->dehydrated(false);
    }

    #[Exposed]
    public function register(): ?RegistrationResponse
    {
        $response = parent::register();
        $user = Filament::auth()->user();

        if ($response === null || ! $user instanceof User || $user->canAccessPanel(Filament::getCurrentOrDefaultPanel())) {
            return $response;
        }

        Filament::auth()->logout();
        session()->invalidate();
        session()->regenerateToken();

        Notification::make()
            ->title('Your account has been created')
            ->body('You can sign in to the applications of your organization. An administrator has to give you access to this panel.')
            ->success()
            ->persistent()
            ->send();

        $this->redirect(Filament::getLoginUrl());

        return null;
    }

    protected function afterRegister(): void
    {
        $user = $this->form->getRecord();

        if ($user instanceof User) {
            app(ConsentTrackingService::class)->recordConsent($user, UserConsent::TYPE_TERMS, (string) config('compliance.terms_version', 'v1.0'));
            app(DefaultRoleAssigner::class)->assign($user);
        }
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
