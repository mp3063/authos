<?php

namespace App\Filament\Pages\Auth;

use App\Filament\Pages\Auth\Concerns\HasSocialLoginButtons;
use App\Models\User;
use App\Models\UserConsent;
use App\Rules\MemberPassword;
use App\Services\Auth\SignUpOffer;
use App\Services\Compliance\ConsentTrackingService;
use App\Services\DefaultRoleAssigner;
use Filament\Auth\Http\Responses\Contracts\RegistrationResponse;
use Filament\Auth\Pages\Register as BaseRegister;
use Filament\Facades\Filament;
use Filament\Forms\Components\Checkbox;
use Filament\Forms\Components\TextInput;
use Filament\Notifications\Notification;
use Filament\Schemas\Components\Component;
use Filament\Schemas\Components\Html;
use Filament\Schemas\Components\RenderHook;
use Filament\Schemas\Components\Text;
use Filament\Schemas\Schema;
use Filament\Support\Components\Attributes\Exposed;
use Filament\View\PanelsRenderHook;
use Illuminate\Contracts\Support\Htmlable;
use Livewire\Attributes\Locked;
use SensitiveParameter;

class Register extends BaseRegister
{
    use HasSocialLoginButtons;

    protected ?bool $hasDatabaseTransactions = true;

    #[Locked]
    public ?string $organization = null;

    public function mount(): void
    {
        $slug = request()->query('organization');
        $this->organization = is_string($slug) ? $slug : null;

        parent::mount();
    }

    private function offer(): ?SignUpOffer
    {
        return once(fn (): ?SignUpOffer => SignUpOffer::fromSlug($this->organization));
    }

    public function getHeading(): string|Htmlable|null
    {
        $offer = $this->offer();

        return $offer === null ? 'You need an invitation to join' : "Join {$offer->organization->name}";
    }

    public function form(Schema $schema): Schema
    {
        return $schema
            ->components([
                $this->getNameFormComponent(),
                $this->getEmailFormComponent(),
                $this->getPasswordFormComponent(),
                $this->getPasswordConfirmationFormComponent(),
                $this->getTermsFormComponent(),
            ]);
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
        if ($this->offer() === null) {
            return null;
        }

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

    /**
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    protected function mutateFormDataBeforeRegister(#[SensitiveParameter] array $data): array
    {
        return [...$data, 'organization_id' => $this->offer()?->organization->id];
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

        return $password->rules(fn (): array => MemberPassword::lengthRules($this->offer()?->organization));
    }

    public function content(Schema $schema): Schema
    {
        if ($this->offer() === null) {
            return $schema->components([
                Text::make('Ask the organization you want to join for an invitation or for its sign-up link.'),
            ]);
        }

        return $schema
            ->components([
                RenderHook::make(PanelsRenderHook::AUTH_REGISTER_FORM_BEFORE),
                $this->getFormContentComponent(),
                RenderHook::make(PanelsRenderHook::AUTH_REGISTER_FORM_AFTER),
                Html::make($this->renderSocialButtons('Sign up with')),
            ]);
    }
}
