<?php

namespace App\Services\Auth;

use App\Events\Auth\LoginFailed;
use App\Events\AuthFailedEvent;
use App\Models\User;
use App\Services\AuthenticationLogService;
use Illuminate\Http\Request;

class LoginFailureRecorder
{
    public function __construct(protected AuthenticationLogService $authLogService) {}

    public function record(Request $request, string $email, ?User $user, ?string $clientId, string $reason, string $logEvent): void
    {
        LoginFailed::dispatch(
            $email,
            $request->ip(),
            $request->userAgent(),
            $reason,
            $user,
            $clientId,
            ['endpoint' => $request->path(), 'method' => $request->method()]
        );

        AuthFailedEvent::dispatch($email, $request->ip(), $user?->organization_id);

        $this->authLogService->logAuthenticationEvent(
            $user ?? new User(['email' => $email]),
            $logEvent,
            ['client_id' => $clientId],
            $request
        );
    }
}
