<?php

namespace App\Filament\Pages\Auth;

use App\Filament\Pages\Auth\Concerns\HasSocialLoginButtons;
use App\Models\User;
use App\Services\Auth\EmailConfirmation;
use App\Services\Auth\LoginFailureRecorder;
use App\Services\Auth\LoginGate;
use App\Services\Auth\PasswordLogin;
use App\Services\AuthenticationLogService;
use Filament\Auth\Http\Responses\Contracts\LoginResponse;
use Filament\Auth\Pages\Login as BaseLogin;
use Filament\Facades\Filament;
use Filament\Schemas\Components\Html;
use Filament\Schemas\Components\RenderHook;
use Filament\Schemas\Schema;
use Filament\Support\Components\Attributes\Exposed;
use Filament\View\PanelsRenderHook;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use SensitiveParameter;

class Login extends BaseLogin
{
    use HasSocialLoginButtons;

    public function form(Schema $schema): Schema
    {
        return $schema
            ->components([
                $this->getEmailFormComponent(),
                $this->getPasswordFormComponent(),
                $this->getRememberFormComponent(),
            ]);
    }

    public function content(Schema $schema): Schema
    {
        return $schema
            ->components([
                RenderHook::make(PanelsRenderHook::AUTH_LOGIN_FORM_BEFORE),
                $this->getFormContentComponent(),
                $this->getMultiFactorChallengeFormContentComponent(),
                RenderHook::make(PanelsRenderHook::AUTH_LOGIN_FORM_AFTER),
                Html::make($this->renderSocialButtons('Sign in with')),
            ]);
    }

    #[Exposed]
    public function authenticate(): ?LoginResponse
    {
        $email = User::normalizeEmail((string) ($this->data['email'] ?? ''));
        $blockedResponse = app(LoginGate::class)->blockedResponse(request(), $email, null);

        if ($blockedResponse !== null) {
            throw ValidationException::withMessages(['data.email' => LoginGate::blockedMessage($blockedResponse)]);
        }

        try {
            $response = parent::authenticate();
        } catch (ValidationException $exception) {
            $this->recordFailedMultiFactorCode($exception, $email);

            throw $exception;
        }

        $user = Filament::auth()->user();

        if ($response !== null && $user instanceof User) {
            app(PasswordLogin::class)->completeSuccessfulLogin(request(), $user, null, [], $user->hasMfaEnabled() ? ['mfa_verified' => true] : []);
        }

        return $response;
    }

    protected function isUserAllowedToAccessPanel(Authenticatable $user): bool
    {
        if ($user instanceof User && ! $user->isDeactivated() && app(EmailConfirmation::class)->refuses($user)) {
            throw ValidationException::withMessages(['data.email' => EmailConfirmation::MESSAGE]);
        }

        return parent::isUserAllowedToAccessPanel($user);
    }

    protected function fireFailedEvent(Guard $guard, ?Authenticatable $user, #[SensitiveParameter] array $credentials): void
    {
        parent::fireFailedEvent($guard, $user, $credentials);

        if ($user instanceof User && Filament::auth()->getProvider()->validateCredentials($user, $credentials)) {
            app(AuthenticationLogService::class)->logAuthenticationEvent($user, 'panel_access_denied', [], request(), false);

            return;
        }

        app(LoginFailureRecorder::class)->record(
            request(),
            User::normalizeEmail((string) ($credentials['email'] ?? '')),
            $user instanceof User ? $user : null,
            null,
            'invalid_credentials',
            'login_failed',
        );
    }

    private function recordFailedMultiFactorCode(ValidationException $exception, string $email): void
    {
        $isMultiFactorError = collect(array_keys($exception->errors()))
            ->contains(fn (string $key) => Str::startsWith($key, ['data.multiFactor', 'multiFactor']));

        if (! $isMultiFactorError) {
            return;
        }

        $user = User::forEmail($email)->first();

        app(LoginFailureRecorder::class)->record(request(), $email, $user, null, 'mfa_invalid_code', 'mfa_verification_failed');
    }
}
