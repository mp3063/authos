<?php

namespace App\Services\Auth;

use App\Enums\LoginResult;
use App\Events\Auth\LoginSuccessful;
use App\Events\AuthLoginEvent;
use App\Models\User;
use App\Services\AuthenticationLogService;
use App\Services\Ldap\LdapPasswordVerifier;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class PasswordLogin
{
    public function __construct(
        protected AuthenticationLogService $authLogService,
        protected LoginGate $gate,
        protected LoginFailureRecorder $failures,
        protected LdapPasswordVerifier $ldapPasswords,
        protected EmailConfirmation $emailConfirmation,
    ) {}

    /**
     * @param  array<string, mixed>  $attemptMetadata
     */
    public function attempt(Request $request, string $email, string $password, ?string $clientId, array $attemptMetadata = []): LoginOutcome
    {
        $email = User::normalizeEmail($email);
        $blockedResponse = $this->gate->blockedResponse($request, $email, $clientId, $attemptMetadata);

        if ($blockedResponse !== null) {
            return new LoginOutcome(LoginResult::Blocked, blockedResponse: $blockedResponse);
        }

        $user = User::forEmail($email)->first();

        if (! $user || (! Hash::check($password, $user->password) && ! $this->ldapPasswords->verifies($user, $password))) {
            $this->failures->record($request, $email, $user, $clientId, 'invalid_credentials', 'login_failed');

            return new LoginOutcome(LoginResult::InvalidCredentials, $user);
        }

        if ($user->isDeactivated()) {
            $this->failures->record($request, $email, $user, $clientId, 'account_inactive', 'login_blocked');

            return new LoginOutcome(LoginResult::Inactive, $user);
        }

        if ($this->emailConfirmation->refuses($user)) {
            return new LoginOutcome(LoginResult::EmailConfirmationRequired, $user);
        }

        if ($user->mustSetUpMfa()) {
            return new LoginOutcome(LoginResult::MfaSetupRequired, $user);
        }

        if ($user->requiresMfa()) {
            $this->authLogService->logAuthenticationEvent($user, 'mfa_required', ['client_id' => $clientId], $request);

            return new LoginOutcome(LoginResult::MfaRequired, $user);
        }

        return new LoginOutcome(LoginResult::Success, $user);
    }

    /**
     * @param  array<int, string>  $scopes
     * @param  array<string, mixed>  $logContext
     */
    public function completeSuccessfulLogin(Request $request, User $user, ?string $clientId, array $scopes, array $logContext = []): void
    {
        LoginSuccessful::dispatch(
            $user,
            $request->ip(),
            $request->userAgent(),
            $clientId,
            $scopes,
            $this->requestMetadata($request)
        );

        AuthLoginEvent::dispatch($user, $request->ip());

        $this->authLogService->logAuthenticationEvent($user, 'login_success', ['client_id' => $clientId, ...$logContext], $request);
    }

    /**
     * @return array{endpoint: string, method: string}
     */
    private function requestMetadata(Request $request): array
    {
        return [
            'endpoint' => $request->path(),
            'method' => $request->method(),
        ];
    }
}
