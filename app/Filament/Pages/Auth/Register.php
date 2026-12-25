<?php

namespace App\Filament\Pages\Auth;

use App\Filament\Pages\Auth\Concerns\HasSocialLoginButtons;
use App\Models\User;
use App\Rules\MemberPassword;
use App\Services\Auth\EmailConfirmation;
use App\Services\Auth\MemberSignUp;
use App\Services\Auth\SignUpOffer;
use App\Services\Auth\SignUpRefused;
use App\Services\Auth\SocialIdentityResolver;
use App\Services\Auth\SocialSignUp;
use App\Services\SocialAuthService;
use Filament\Actions\Action;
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
use Illuminate\Validation\ValidationException;
use Livewire\Attributes\Locked;
use SensitiveParameter;

class Register extends BaseRegister
{
    use HasSocialLoginButtons;

    private const string TERMS_MESSAGE = 'Accept the terms of service to create an account.';

    protected ?bool $hasDatabaseTransactions = true;

    #[Locked]
    public ?string $organization = null;

    #[Locked]
    public ?string $invitation = null;

    public function mount(): void
    {
        [$slug, $token] = [request()->query('organization'), request()->query('invitation')];
        $this->organization = is_string($slug) ? $slug : null;
        $this->invitation = is_string($token) ? $token : null;

        parent::mount();
    }

    private function offer(): ?SignUpOffer
    {
        return once(fn (): ?SignUpOffer => SignUpOffer::fromLink($this->organization, $this->invitation));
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
            ->validationMessages(['accepted' => self::TERMS_MESSAGE])
            ->dehydrated(false);
    }

    #[Exposed]
    public function register(): ?RegistrationResponse
    {
        $offer = $this->offer();

        if ($offer === null) {
            return null;
        }

        if ($offer->invitation !== null) {
            $this->data['email'] = $offer->invitation->email;
        }

        try {
            $response = parent::register();
        } catch (SignUpRefused $refusal) {
            throw ValidationException::withMessages(['data.email' => $refusal->getMessage()]);
        }

        $user = Filament::auth()->user();

        if ($response === null || ! $user instanceof User || (! $user->must_confirm_email && $user->canAccessPanel(Filament::getCurrentOrDefaultPanel()))) {
            return $response;
        }

        Filament::auth()->logout();
        session()->invalidate();
        session()->regenerateToken();

        if ($user->must_confirm_email) {
            app(EmailConfirmation::class)->sendLink($user);
            self::notifyMember('Confirm your email', EmailConfirmation::MESSAGE);
        } else {
            self::notifyMemberWithoutPanelAccess();
        }

        $this->redirect(Filament::getLoginUrl());

        return null;
    }

    #[Exposed]
    public function signUpWith(string $provider): void
    {
        $socialAuth = app(SocialAuthService::class);

        if ($this->offer() === null || ! $socialAuth->isProviderEnabled($provider) || ! SocialIdentityResolver::canVouchForEmail($provider)) {
            return;
        }

        if (! ($this->data['terms_accepted'] ?? false)) {
            throw ValidationException::withMessages(['data.terms_accepted' => self::TERMS_MESSAGE]);
        }

        $this->redirect($socialAuth->getRedirectUrl($provider, new SocialSignUp($this->organization, $this->invitation, true)));
    }

    public static function notifyMemberWithoutPanelAccess(): void
    {
        self::notifyMember('Your account has been created', 'You can sign in to the applications of your organization. An administrator has to give you access to this panel.');
    }

    private static function notifyMember(string $title, string $body): void
    {
        Notification::make()
            ->title($title)
            ->body($body)
            ->success()
            ->persistent()
            ->send();
    }

    /**
     * @throws SignUpRefused
     */
    protected function beforeValidate(): void
    {
        app(MemberSignUp::class)->begin($this->offer());
    }

    /**
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    protected function mutateFormDataBeforeRegister(#[SensitiveParameter] array $data): array
    {
        return [
            ...$data,
            'organization_id' => $this->offer()?->organization->id,
            'email_verified_at' => $this->offer()?->invitation === null ? null : now(),
        ];
    }

    protected function afterRegister(): void
    {
        $user = $this->form->getRecord();

        if ($user instanceof User) {
            app(MemberSignUp::class)->complete($user, $this->offer());
        }
    }

    protected function getEmailFormComponent(): Component
    {
        /** @var TextInput $email */
        $email = parent::getEmailFormComponent();
        $invitation = $this->offer()?->invitation;

        return $email->default($invitation?->email)->readOnly($invitation !== null);
    }

    protected function getPasswordFormComponent(): Component
    {
        /** @var TextInput $password */
        $password = parent::getPasswordFormComponent();

        return $password->rules(fn (): array => MemberPassword::lengthRules($this->offer()?->organization));
    }

    public function content(Schema $schema): Schema
    {
        $offer = $this->offer();

        if ($offer === null) {
            return $schema->components([
                Text::make('Ask the organization you want to join for an invitation or for its sign-up link.'),
            ]);
        }

        $account = $offer->invitedAccount();

        if ($account !== null) {
            return $schema->components($offer->isFor($account) ? [
                Text::make('You already have an account. Sign in to accept the invitation.'),
                Action::make('signIn')->label('Sign in and accept')->url($offer->invitation?->getInvitationUrl()),
            ] : [
                Text::make("The account with the invited email address cannot join {$offer->organization->name}. Ask for an invitation to a different address."),
            ]);
        }

        return $schema
            ->components([
                RenderHook::make(PanelsRenderHook::AUTH_REGISTER_FORM_BEFORE),
                $this->getFormContentComponent(),
                RenderHook::make(PanelsRenderHook::AUTH_REGISTER_FORM_AFTER),
                Html::make($this->renderSocialButtons('Sign up with', 'signUpWith', true)),
            ]);
    }
}
