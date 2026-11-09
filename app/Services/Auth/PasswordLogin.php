<?php

namespace App\Services\Auth;

use App\Enums\LoginResult;
use App\Events\Auth\LoginAttempted;
use App\Events\Auth\LoginFailed;
use App\Events\Auth\LoginSuccessful;
use App\Events\AuthFailedEvent;
use App\Events\AuthLoginEvent;
use App\Models\User;
use App\Services\AuthenticationLogService;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class PasswordLogin
{
    public function __construct(protected AuthenticationLogService $authLogService) {}

    /**
     * @param  array<string, mixed>  $attemptMetadata
     */
    public function attempt(Request $request, string $email, string $password, ?string $clientId, array $attemptMetadata = []): LoginOutcome
    {
        try {
            LoginAttempted::dispatch($email, $request->ip(), $request->userAgent(), $clientId, $attemptMetadata);
        } catch (HttpResponseException $e) {
            $response = $e->getResponse();

            if (! $response instanceof JsonResponse) {
                throw $e;
            }

            return new LoginOutcome(LoginResult::Blocked, blockedResponse: $response);
        }

        $user = User::where('email', $email)->first();

        if (! $user || ! Hash::check($password, $user->password)) {
            $this->recordFailure($request, $email, $user, $clientId, 'invalid_credentials', 'login_failed');

            return new LoginOutcome(LoginResult::InvalidCredentials, $user);
        }

        if (isset($user->is_active) && ! $user->is_active) {
            $this->recordFailure($request, $email, $user, $clientId, 'account_inactive', 'login_blocked');

            return new LoginOutcome(LoginResult::Inactive, $user);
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
     */
    public function completeSuccessfulLogin(Request $request, User $user, ?string $clientId, array $scopes): void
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

        $this->authLogService->logAuthenticationEvent($user, 'login_success', ['client_id' => $clientId], $request);
    }

    private function recordFailure(Request $request, string $email, ?User $user, ?string $clientId, string $reason, string $logEvent): void
    {
        LoginFailed::dispatch(
            $email,
            $request->ip(),
            $request->userAgent(),
            $reason,
            $user,
            $clientId,
            $this->requestMetadata($request)
        );

        AuthFailedEvent::dispatch($email, $request->ip(), $user?->organization_id);

        $this->authLogService->logAuthenticationEvent(
            $user ?? new User(['email' => $email]),
            $logEvent,
            ['client_id' => $clientId],
            $request
        );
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
