<?php

namespace App\Services;

use App\Models\Application;
use App\Models\Organization;
use App\Models\SSOConfiguration;
use App\Models\SSOSession;
use App\Models\User;
use App\Services\Saml\SamlMessageBuilder;
use App\Services\Saml\SamlSignatureValidator;
use App\Services\SSO\SsoAccessPolicy;
use App\Services\SSO\SsoSessionIssuer;
use App\Services\SSO\SsoSessionManager;
use Exception;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;

class SSOService
{
    public function __construct(
        protected SamlService $samlService,
        protected SamlSignatureValidator $signatureValidator,
        protected SsoSessionManager $sessions,
        protected SsoAccessPolicy $accessPolicy,
        protected SsoSessionIssuer $sessionIssuer,
        protected SamlMessageBuilder $messageBuilder,
    ) {}

    /**
     * Initiate SSO flow for an application
     *
     * @throws Exception
     */
    public function initiateSSOFlow(int $userId, int $applicationId, int $ssoConfigId, ?string $redirectUri = null): array
    {
        $user = User::findOrFail($userId);
        /** @var User $user */
        $application = Application::findOrFail($applicationId);
        /** @var Application $application */
        $ssoConfig = SSOConfiguration::findOrFail($ssoConfigId);

        // Check if config is active first
        if (! $ssoConfig->is_active) {
            throw new Exception('SSO configuration is not active');
        }

        // Validate redirect URI if provided
        if ($redirectUri && ! $this->accessPolicy->isValidRedirectUri($redirectUri, $ssoConfig)) {
            throw ValidationException::withMessages([
                'redirect_uri' => ['Invalid redirect URI for this SSO configuration'],
            ]);
        }

        // Check organization match by comparing config's application's organization with user's organization
        $ssoConfigApplication = $ssoConfig->application;
        if ($user->organization_id !== $ssoConfigApplication->organization_id) {
            throw new Exception('SSO configuration does not belong to the same organization');
        }

        if ($ssoConfig->application_id !== $applicationId) {
            throw new Exception('SSO configuration does not belong to this application');
        }

        // Check user access
        if (! $this->accessPolicy->userCanAccessApplication($user, $application)) {
            throw new Exception('User does not have access to this application');
        }

        // Generate state parameter for CSRF protection
        $state = Str::random(32);

        $allowedScopes = $this->accessPolicy->getAllowedScopes($application, $ssoConfig);
        $samlRequestId = null;

        if (in_array($ssoConfig->provider, ['saml', 'saml2'], true)) {
            [$redirectUrl, $samlRequestId] = $this->samlRedirect($ssoConfig, $state);
        } else {
            /** @var array<string, mixed> $configuration */
            $configuration = $ssoConfig->configuration ?? $ssoConfig->settings ?? [];
            $authEndpoint = $configuration['authorization_endpoint'] ?? $ssoConfig->callback_url;

            $redirectUrl = $authEndpoint.'?'.http_build_query([
                'client_id' => $configuration['client_id'] ?? '',
                'response_type' => 'code',
                'scope' => implode(' ', $allowedScopes),
                'redirect_uri' => $redirectUri ?? $ssoConfig->callback_url,
                'state' => $state,
            ]);
        }

        $session = SSOSession::create([
            'user_id' => $user->id,
            'application_id' => $application->id,
            'external_session_id' => $state,
            'ip_address' => request()->ip() ?? '127.0.0.1',
            'user_agent' => request()->userAgent() ?? 'test',
            'expires_at' => now()->addMinutes(10),
            'metadata' => [
                'pending' => true,
                'state' => $state,
                'redirect_uri' => $redirectUri ?? $ssoConfig->callback_url,
                'scopes' => $allowedScopes,
                ...($samlRequestId !== null ? ['saml_request_id' => $samlRequestId] : []),
            ],
        ]);

        return [
            'redirect_url' => $redirectUrl,
            'state' => $state,
            'expires_at' => $session->expires_at->toISOString(),
        ];
    }

    /**
     * @return array{0: string, 1: string}
     *
     * @throws Exception
     */
    private function samlRedirect(SSOConfiguration $ssoConfig, string $relayState): array
    {
        $idpSsoUrl = $ssoConfig->configuration['idp_sso_url'] ?? $ssoConfig->configuration['sso_url'] ?? $ssoConfig->settings['saml_sso_url'] ?? null;

        if (! is_string($idpSsoUrl) || $idpSsoUrl === '') {
            throw new Exception('SAML configuration has no IdP SSO URL');
        }

        $authnRequest = $this->messageBuilder->generateAuthnRequest(
            $this->messageBuilder->spEntityId($ssoConfig, config('app.url', url('/'))),
            url('/api/v1/sso/saml/callback'),
            $idpSsoUrl,
        );

        $query = http_build_query([
            'SAMLRequest' => base64_encode((string) gzdeflate($authnRequest['xml'])),
            'RelayState' => $relayState,
        ]);

        return [$idpSsoUrl.(str_contains($idpSsoUrl, '?') ? '&' : '?').$query, $authnRequest['id']];
    }

    /**
     * Initiate SSO flow for an application (legacy method)
     *
     * @throws Exception
     * @throws ValidationException
     */
    public function initiateSSO(
        int $applicationId,
        string $redirectUri,
        User $user,
        string $ipAddress,
        string $userAgent
    ): array {
        $application = Application::with('ssoConfiguration')->findOrFail($applicationId);
        /** @var Application $application */
        if (! $application->hasSSOEnabled()) {
            throw new Exception('SSO is not enabled for this application');
        }

        $ssoConfig = $application->ssoConfiguration;

        // Validate redirect URI
        if (! $this->accessPolicy->isValidRedirectUri($redirectUri, $ssoConfig)) {
            throw ValidationException::withMessages([
                'redirect_uri' => 'Invalid redirect URI for this application',
            ]);
        }

        // Check if user has access to this application
        if (! $this->accessPolicy->userCanAccessApplication($user, $application)) {
            throw new Exception('User does not have access to this application');
        }

        // Create or update SSO session
        $session = $this->sessions->createOrUpdateSession($user, $application, $ipAddress, $userAgent);

        // Generate authorization code (temporary)
        $authCode = Str::random(32);

        // Store auth code in session metadata for validation
        $this->sessions->updateSessionMetadata($session, [
            'auth_code' => $authCode,
            'auth_code_expires' => now()->addMinutes(10)->timestamp,
            'redirect_uri' => $redirectUri,
        ]);

        return [
            'auth_code' => $authCode,
            'redirect_uri' => $redirectUri,
            'expires_in' => 600, // 10 minutes
            'state' => $session->session_token,
        ];
    }

    /**
     * Validate callback and exchange auth code for session token
     *
     * @throws Exception
     */
    public function validateCallback(
        string $authCode,
        int $applicationId,
        ?string $redirectUri = null
    ): array {
        Application::findOrFail($applicationId);

        // Find session with this auth code
        $session = SSOSession::where('application_id', $applicationId)
            ->whereJsonContains('metadata->auth_code', $authCode)
            ->active()
            ->first();

        if (! $session) {
            throw new Exception('Invalid or expired authorization code');
        }

        $metadata = $session->metadata ?? [];

        // Check auth code expiration
        if (! isset($metadata['auth_code_expires']) ||
          now()->timestamp > $metadata['auth_code_expires']) {
            throw new Exception('Authorization code has expired');
        }

        // Validate redirect URI if provided
        if ($redirectUri && isset($metadata['redirect_uri']) &&
          $metadata['redirect_uri'] !== $redirectUri) {
            throw new Exception('Redirect URI mismatch');
        }

        // Clear auth code from metadata
        unset($metadata['auth_code'], $metadata['auth_code_expires']);
        $session->metadata = $metadata;
        $session->save();

        return [
            'access_token' => $session->session_token,
            'refresh_token' => $session->refresh_token,
            'token_type' => 'Bearer',
            'expires_in' => $session->expires_at->timestamp - now()->timestamp,
            'user' => [
                'id' => $session->user->id,
                'name' => $session->user->name,
                'email' => $session->user->email,
            ],
        ];
    }

    /**
     * Get SSO configuration for an application
     *
     * @throws Exception
     */
    public function getConfiguration(int $applicationId): SSOConfiguration
    {
        $application = Application::with('ssoConfiguration')->findOrFail($applicationId);

        if (! $application->ssoConfiguration) {
            throw new Exception('SSO is not configured for this application');
        }

        return $application->ssoConfiguration;
    }

    /**
     * Create SSO configuration for an application
     *
     * @throws Exception
     */
    public function createConfiguration(
        int $applicationId,
        string $logoutUrl,
        string $callbackUrl,
        array $allowedDomains,
        int $sessionLifetime = 3600,
        array $settings = []
    ): SSOConfiguration {
        $application = Application::findOrFail($applicationId);

        // Check if configuration already exists
        if ($application->ssoConfiguration) {
            throw new Exception('SSO configuration already exists for this application');
        }

        return SSOConfiguration::create([
            'application_id' => $applicationId,
            'logout_url' => $logoutUrl,
            'callback_url' => $callbackUrl,
            'allowed_domains' => $allowedDomains,
            'session_lifetime' => $sessionLifetime,
            'settings' => $settings,
        ]);
    }

    /**
     * Update SSO configuration
     *
     * @throws Exception
     */
    public function updateConfiguration(
        int $applicationId,
        array $updates
    ): SSOConfiguration {
        $application = Application::with('ssoConfiguration')->findOrFail($applicationId);

        if (! $application->ssoConfiguration) {
            throw new Exception('SSO configuration does not exist for this application');
        }

        $application->ssoConfiguration->update($updates);

        return $application->ssoConfiguration->fresh();
    }

    /**
     * Get SSO configuration for organization
     */
    public function getSSOConfiguration(int $organizationId): ?SSOConfiguration
    {
        return SSOConfiguration::whereHas('application', function ($query) use ($organizationId) {
            $query->where('organization_id', $organizationId);
        })->where('is_active', true)->first();
    }

    /**
     * Validate SAML response
     *
     * @throws Exception
     */
    public function validateSAMLResponse(string $samlResponse, string|int $requestId, string $acsUrl): array
    {
        $expectedInResponseTo = null;

        // Find the SSO session by request ID in metadata or external_session_id if it's a string, otherwise treat as application ID
        if (is_string($requestId)) {
            $session = $this->findPendingSamlSession($requestId);
            $application = $session->application;
            $expectedInResponseTo = $session->metadata['saml_request_id'] ?? null;

            if (! is_string($expectedInResponseTo) || $expectedInResponseTo === '') {
                throw new Exception('Pending SAML session has no request ID');
            }
        } else {
            $application = Application::findOrFail($requestId);
        }

        if (! $application->ssoConfiguration) {
            throw new Exception('SSO configuration not found for application');
        }

        $ssoConfig = $application->ssoConfiguration;

        // Parse SAML assertion using proper XML parsing
        $userInfo = $this->samlService->parseAssertion($samlResponse);

        $x509Cert = $ssoConfig->configuration['x509_cert']
            ?? $ssoConfig->settings['x509_cert']
            ?? null;

        $this->signatureValidator->validate($samlResponse, $x509Cert);
        $this->samlService->validateAssertion($userInfo, $ssoConfig, $acsUrl, $expectedInResponseTo);

        // Apply attribute mapping
        $userInfo = $this->samlService->applyAttributeMapping($userInfo, $ssoConfig);

        return [
            'user_info' => $userInfo,
            'application_id' => $application->id,
            'validated_at' => now(),
            'success' => true,
        ];
    }

    /**
     * Process SAML callback
     *
     * @throws Exception
     */
    public function processSamlCallback(string $samlResponse, ?string $relayState, string $acsUrl): array
    {
        $pendingSession = $this->findPendingSamlSession($relayState ?? 'default-request');

        try {
            return $this->completeSamlCallback($samlResponse, $pendingSession, $acsUrl);
        } finally {
            $pendingSession->delete();
        }
    }

    /**
     * @throws Exception
     */
    private function findPendingSamlSession(string $requestId): SSOSession
    {
        $session = SSOSession::pending()
            ->where(fn ($match) => $match->where('external_session_id', $requestId)->orWhereJsonContains('metadata->saml_request_id', $requestId))
            ->where('expires_at', '>', now())
            ->whereHas('application.ssoConfiguration', fn ($config) => $config->whereIn('provider', ['saml', 'saml2']))
            ->first();

        if (! $session) {
            throw new Exception('SSO session not found');
        }

        return $session;
    }

    /**
     * @throws Exception
     */
    private function completeSamlCallback(string $samlResponse, SSOSession $pendingSession, string $acsUrl): array
    {
        try {
            [$user, $application] = $this->verifySamlUser($samlResponse, $pendingSession, $acsUrl);
        } catch (Exception $e) {
            $user = User::find($pendingSession->user_id);
            $configuration = SSOConfiguration::where('application_id', $pendingSession->application_id)->first();

            if ($user !== null && $configuration !== null) {
                $this->sessionIssuer->recordRefusal($user, $configuration, 'sso_callback_failed', $e->getMessage());
            }

            throw $e;
        }

        $attributes = [
            'ip_address' => request()->ip() ?? '127.0.0.1',
            'user_agent' => request()->userAgent() ?? 'SAML Client',
        ];

        if (! $user->requiresMfa()) {
            return $this->sessionIssuer->issue($user, $application->ssoConfiguration, $attributes);
        }

        return $this->sessionIssuer->challenge($user, $application->ssoConfiguration, $attributes);
    }

    /**
     * @return array{User, Application}
     *
     * @throws Exception
     */
    private function verifySamlUser(string $samlResponse, SSOSession $pendingSession, string $acsUrl): array
    {
        $validationResult = $this->validateSAMLResponse($samlResponse, (string) $pendingSession->external_session_id, $acsUrl);

        // Create or find user based on SAML response
        $userInfo = $validationResult['user_info'];

        // Find or create application
        $application = Application::find($validationResult['application_id']);
        if (! $application) {
            throw new Exception('Application not found');
        }

        // Try NameID first (raw identifier before attribute mapping), then mapped email
        $organizationUsers = User::where('organization_id', $application->organization_id);
        $user = (clone $organizationUsers)->forEmail($userInfo['name_id'] ?? $userInfo['email'])->first()
            ?? (clone $organizationUsers)->forEmail($userInfo['email'])->first();

        if (! $user) {
            throw new Exception('User not found: '.$userInfo['email']);
        }

        if ($user->id !== $pendingSession->user_id) {
            throw new Exception('SAML assertion names another user than the pending request');
        }

        return [$user, $application];
    }

    /**
     * Get organization metadata for SSO
     *
     * @throws Exception
     */
    public function getOrganizationMetadata(string $organizationSlug): array
    {
        $organization = Organization::where('slug', $organizationSlug)->first();

        if (! $organization) {
            throw new Exception('Organization not found');
        }

        // Get SSO configuration for this organization
        $ssoConfiguration = $this->getSSOConfiguration($organization->id);

        if (! $ssoConfiguration) {
            throw new Exception('No active SSO configuration found for this organization');
        }

        return [
            'organization' => $organization,
            'sso_configuration' => [
                'provider' => $ssoConfiguration->configuration['provider'] ?? 'oidc',
                'endpoints' => [
                    'callback_url' => $ssoConfiguration->callback_url,
                    'logout_url' => $ssoConfiguration->logout_url,
                ],
            ],
            'supported_flows' => ['authorization_code', 'saml2'],
            'security_requirements' => [
                'allowed_domains' => $ssoConfiguration->allowed_domains,
                'session_lifetime' => $ssoConfiguration->session_lifetime,
            ],
            'endpoints' => [
                'initiate' => url('/api/v1/sso/initiate'),
                'callback' => url('/api/v1/sso/callback'),
                'metadata' => url('/api/v1/sso/metadata/'.$organizationSlug),
                'logout' => url('/api/v1/sso/logout'),
            ],
        ];
    }
}
