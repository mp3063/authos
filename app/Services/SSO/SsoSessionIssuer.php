<?php

namespace App\Services\SSO;

use App\Models\AuthenticationLog;
use App\Models\SSOConfiguration;
use App\Models\SSOSession;
use App\Models\User;
use App\Models\UserApplication;
use App\Services\Auth\EmailConfirmation;
use App\Services\Auth\MfaChallengeStore;
use App\Services\Auth\MfaSetupTokenIssuer;
use App\Services\AuthenticationLogService;
use Exception;
use Illuminate\Http\JsonResponse;

class SsoSessionIssuer
{
    public function __construct(
        private readonly SsoSessionManager $sessions,
        private readonly MfaChallengeStore $challenges,
        private readonly MfaSetupTokenIssuer $setupTokens,
        private readonly AuthenticationLogService $authLogService,
        private readonly EmailConfirmation $emailConfirmation,
    ) {}

    /**
     * @param  array{ip_address: string, user_agent: string, new_session?: bool, metadata?: array<string, mixed>}  $attributes
     * @param  array<string, mixed>  $logMetadata
     */
    public function issue(User $user, SSOConfiguration $configuration, array $attributes, array $logMetadata = []): array
    {
        $this->refuseDeactivated($user, $configuration);

        if ($this->emailConfirmation->refuses($user)) {
            return ['email_confirmation_required' => true];
        }

        $application = $configuration->application->setRelation('ssoConfiguration', $configuration);
        $expiresAt = now()->addSeconds($configuration->getSessionLifetimeInSeconds());
        $session = ($attributes['new_session'] ?? false)
            ? SSOSession::create([
                'user_id' => $user->id,
                'application_id' => $application->id,
                'ip_address' => $attributes['ip_address'],
                'user_agent' => $attributes['user_agent'],
                'expires_at' => $expiresAt,
            ])
            : $this->sessions->createOrUpdateSession($user, $application, $attributes['ip_address'], $attributes['user_agent']);
        $session->expires_at = $expiresAt;
        $this->sessions->updateSessionMetadata($session, $attributes['metadata'] ?? []);
        $this->recordLogin($session, $configuration, $logMetadata);

        return [
            'success' => true,
            'user' => [
                'id' => $user->id,
                'name' => $user->name,
                'email' => $user->email,
            ],
            'session' => [
                'id' => $session->id,
                'session_token' => $session->session_token,
                'token' => $session->session_token,
                'expires_at' => $session->expires_at->toISOString(),
            ],
            'application' => [
                'id' => $application->id,
                'name' => $application->name,
            ],
            'tokens' => [
                'access_token' => $session->session_token,
                'token_type' => 'Bearer',
                'expires_in' => $session->expires_at->timestamp - now()->timestamp,
            ],
        ];
    }

    /**
     * @param  array<string, mixed>  $metadata
     */
    private function recordLogin(SSOSession $session, SSOConfiguration $configuration, array $metadata): void
    {
        UserApplication::recordLogin($session->user_id, $session->application_id);
        $this->log($session->user_id, $configuration, 'sso_login_success', ['session_id' => $session->id, ...$metadata]);
    }

    public function recordRefusal(User $user, SSOConfiguration $configuration, string $event, string $reason): void
    {
        $this->log($user->id, $configuration, $event, ['reason' => $reason]);
    }

    public function recordRefusedRequest(SSOSession $pendingSession, string $reason): void
    {
        $user = User::find($pendingSession->user_id);
        $configuration = SSOConfiguration::where('application_id', $pendingSession->application_id)->first();

        if ($user !== null && $configuration !== null) {
            $this->recordRefusal($user, $configuration, 'sso_callback_failed', $reason);
        }
    }

    /**
     * @param  array<string, mixed>  $metadata
     */
    private function log(int $userId, SSOConfiguration $configuration, string $event, array $metadata): void
    {
        AuthenticationLog::create([
            'user_id' => $userId,
            'application_id' => $configuration->application_id,
            'event' => $event,
            'success' => $event === 'sso_login_success',
            'ip_address' => request()->ip() ?? '127.0.0.1',
            'user_agent' => request()->userAgent() ?? 'Unknown',
            'metadata' => ['provider' => $configuration->provider, 'sso_configuration_id' => $configuration->id, ...$metadata],
        ]);
    }

    /**
     * @param  array{ip_address: string, user_agent: string, new_session?: bool, metadata?: array<string, mixed>}  $attributes
     */
    public function challenge(User $user, SSOConfiguration $configuration, array $attributes): array
    {
        $this->refuseDeactivated($user, $configuration);

        if ($this->emailConfirmation->refuses($user)) {
            return ['email_confirmation_required' => true];
        }

        if ($user->mustSetUpMfa()) {
            $this->authLogService->logAuthenticationEvent($user, 'mfa_setup_required', ['sso_configuration_id' => $configuration->id]);

            return ['mfa_setup_required' => true, ...$this->setupTokens->issue($user)];
        }

        $this->authLogService->logAuthenticationEvent($user, 'mfa_required', ['sso_configuration_id' => $configuration->id]);

        return [
            'mfa_required' => true,
            'challenge_token' => $this->challenges->create($user, [
                'kind' => 'sso',
                'sso_configuration_id' => $configuration->id,
                'attributes' => $attributes,
            ]),
            'available_methods' => $user->getMfaMethods(),
        ];
    }

    public function challengeResponse(array $result): ?JsonResponse
    {
        if ($result['email_confirmation_required'] ?? false) {
            return EmailConfirmation::response();
        }

        if ($result['mfa_setup_required'] ?? false) {
            return response()->json([
                'message' => 'Your organization requires multi-factor authentication. Set it up to continue.',
                'error' => 'mfa_setup_required',
                'mfa_setup_required' => true,
                'setup_token' => $result['setup_token'],
                'token_type' => $result['token_type'],
                'expires_in' => $result['expires_in'],
            ], 403);
        }

        if ($result['mfa_required'] ?? false) {
            return response()->json([
                'message' => 'Multi-factor authentication is required',
                'mfa_required' => true,
                'challenge_token' => $result['challenge_token'],
                'available_methods' => $result['available_methods'],
            ], 202);
        }

        return null;
    }

    /**
     * @throws Exception
     */
    private function refuseDeactivated(User $user, SSOConfiguration $configuration): void
    {
        if ($user->isDeactivated()) {
            $this->recordRefusal($user, $configuration, 'sso_login_failed', 'account_inactive');

            throw new Exception('User is deactivated');
        }
    }
}
