<?php

namespace App\Http\Controllers\Api;

use App\Events\MfaDisabledEvent;
use App\Events\MfaEnabledEvent;
use App\Mail\MfaSetupConfirmation;
use App\Models\User;
use App\Services\Auth\MfaCodeVerifier;
use App\Services\Auth\MfaSetupTokenIssuer;
use App\Services\Auth\TotpEnrollment;
use App\Services\AuthenticationLogService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Illuminate\Validation\Rule;

class MfaController extends BaseController
{
    public function __construct(
        protected AuthenticationLogService $authLogService,
        protected MfaCodeVerifier $mfaCodeVerifier,
        protected MfaSetupTokenIssuer $setupTokenIssuer,
        protected TotpEnrollment $totpEnrollment,
    ) {
        $this->middleware('auth:api');
    }

    /**
     * Get MFA status
     */
    public function mfaStatus(): JsonResponse
    {
        $user = Auth::user();

        return response()->json([
            'data' => [
                'mfa_enabled' => $user->hasMfaEnabled(),
                'mfa_methods' => $user->mfa_methods ?? [],
                'backup_codes_count' => count($user->mfa_backup_codes ?? []),
                'totp_configured' => ! empty($user->two_factor_secret),
            ],
        ]);
    }

    /**
     * Setup TOTP for MFA
     */
    public function setupTotp(): JsonResponse
    {
        $user = Auth::user();

        if ($user->hasMfaEnabled()) {
            return response()->json([
                'success' => false,
                'error' => 'resource_conflict',
                'error_description' => 'MFA is already enabled for this account.',
            ], 409);
        }

        $enrollment = $this->totpEnrollment->begin($user);

        return response()->json([
            'success' => true,
            'data' => [
                'secret' => $enrollment['secret'],
                'qr_code_url' => $enrollment['qr_code_url'],
                'backup_codes' => [], // Will be generated after verification
            ],
            'message' => 'TOTP setup initiated. Please verify to complete setup.',
        ]);
    }

    /**
     * Verify and enable TOTP
     */
    public function verifyTotp(Request $request): JsonResponse
    {
        MfaCodeVerifier::normalizeInput($request, 'code');

        $request->validate([
            'code' => 'required|string|size:6',
        ]);

        $user = Auth::user();

        if (! $user->two_factor_secret) {
            return response()->json([
                'error' => 'resource_not_found',
                'error_description' => 'TOTP setup not initiated.',
            ], 404);
        }

        $backupCodes = $this->totpEnrollment->confirm($user, $request->code);

        if ($backupCodes === null) {
            return response()->json([
                'error' => 'authentication_failed',
                'error_description' => 'Invalid TOTP code.',
            ], 401);
        }

        return response()->json([
            'data' => [
                'backup_codes' => $backupCodes,
            ],
            'message' => 'TOTP enabled successfully. Please store your backup codes safely.',
        ]);
    }

    /**
     * Disable TOTP
     */
    public function disableTotp(Request $request): JsonResponse
    {
        $user = Auth::user();

        if ($user->organization?->requiresMfa()) {
            return $this->mfaRequiredByOrganizationResponse();
        }

        $request->validate([
            'password' => 'required|string',
            'code' => [Rule::requiredIf($user->hasMfaEnabled()), 'string'],
        ]);

        // Verify password
        if (! Hash::check($request->password, $user->password)) {
            return response()->json([
                'error' => 'authentication_failed',
                'error_description' => 'Password is incorrect.',
            ], 401);
        }

        if ($user->hasMfaEnabled() && ! $this->verifySecondFactor($user, $request->code)) {
            return $this->invalidSecondFactorResponse();
        }

        // Disable MFA
        $user->update([
            'two_factor_secret' => null,
            'mfa_methods' => null,
            'two_factor_recovery_codes' => null,
            'two_factor_confirmed_at' => null,
        ]);

        MfaDisabledEvent::dispatch($user);

        // Log MFA disabled event
        $this->authLogService->logAuthenticationEvent(
            $user,
            'mfa_disabled',
            [],
            $request
        );

        return response()->json([
            'message' => 'TOTP disabled successfully.',
        ]);
    }

    /**
     * Get recovery codes
     */
    public function getRecoveryCodes(Request $request): JsonResponse
    {
        $request->validate([
            'password' => 'required|string',
        ]);

        $user = Auth::user();

        // Verify password
        if (! Hash::check($request->password, $user->password)) {
            return response()->json([
                'error' => 'authentication_failed',
                'error_description' => 'Password is incorrect.',
            ], 401);
        }

        if (! $user->hasMfaEnabled()) {
            return response()->json([
                'error' => 'resource_not_found',
                'error_description' => 'MFA is not enabled.',
            ], 404);
        }

        return response()->json([
            'data' => [
                'recovery_codes' => $user->mfa_backup_codes,
            ],
        ]);
    }

    /**
     * Regenerate recovery codes
     */
    public function regenerateRecoveryCodes(Request $request): JsonResponse
    {
        $request->validate([
            'password' => 'required|string',
        ]);

        $user = Auth::user();

        if (! Hash::check($request->password, $user->password)) {
            return response()->json([
                'error' => 'authentication_failed',
                'error_description' => 'Password is incorrect.',
            ], 401);
        }

        if (! $user->hasMfaEnabled()) {
            return response()->json([
                'error' => 'resource_not_found',
                'error_description' => 'MFA is not enabled.',
            ], 404);
        }

        // Generate new backup codes
        $backupCodes = $this->totpEnrollment->generateRecoveryCodes();

        $user->update(['two_factor_recovery_codes' => $backupCodes]);

        // Log recovery codes regenerated
        $this->authLogService->logAuthenticationEvent(
            $user,
            'recovery_codes_regenerated',
            [],
            $request
        );

        return response()->json([
            'data' => [
                'recovery_codes' => $backupCodes,
            ],
            'message' => 'Recovery codes regenerated successfully.',
        ]);
    }

    /**
     * Enable MFA after setup
     */
    public function enableMfa(Request $request): JsonResponse
    {
        MfaCodeVerifier::normalizeInput($request, 'code');

        $request->validate([
            'code' => 'required|string|size:6',
        ]);

        $user = Auth::user();

        if (! $user->two_factor_secret) {
            return response()->json([
                'success' => false,
                'error' => 'resource_not_found',
                'error_description' => 'TOTP setup not initiated.',
            ], 404);
        }

        if (! $this->mfaCodeVerifier->verifyTotpCode($user, $request->code)) {
            return response()->json([
                'success' => false,
                'error' => 'authentication_failed',
                'error_description' => 'Invalid TOTP code.',
            ], 401);
        }

        // Generate backup codes
        $backupCodes = $this->totpEnrollment->generateRecoveryCodes();

        // Enable MFA
        $user->update([
            'mfa_methods' => ['totp'],
            'mfa_backup_codes' => $backupCodes, // Mutator handles JSON encoding to two_factor_recovery_codes
            'two_factor_confirmed_at' => now(),
        ]);

        MfaEnabledEvent::dispatch($user);

        // Log MFA enabled event
        $this->authLogService->logAuthenticationEvent(
            $user,
            'mfa_enabled',
            [],
            $request
        );

        // Send MFA setup confirmation email
        Mail::to($user)->send(new MfaSetupConfirmation($user, ['totp']));

        $this->setupTokenIssuer->revokeOutstanding($user);

        return response()->json([
            'success' => true,
            'data' => [
                'backup_codes' => $backupCodes,
                'mfa_enabled' => true,
                'methods' => ['totp'],
            ],
            'message' => 'MFA enabled successfully. Please store your backup codes safely.',
        ]);
    }

    /**
     * Disable MFA
     */
    public function disableMfa(Request $request): JsonResponse
    {
        $user = Auth::user();

        if ($user->organization?->requiresMfa()) {
            return $this->mfaRequiredByOrganizationResponse();
        }

        $request->validate([
            'password' => 'required|string',
            'code' => [Rule::requiredIf($user->hasMfaEnabled()), 'string'],
        ]);

        if (! Hash::check($request->password, $user->password)) {
            return response()->json([
                'error' => 'authentication_failed',
                'error_description' => 'Password is incorrect.',
            ], 401);
        }

        if ($user->hasMfaEnabled() && ! $this->verifySecondFactor($user, $request->code)) {
            return $this->invalidSecondFactorResponse();
        }

        // Disable MFA for the user
        $user->update([
            'two_factor_secret' => null,
            'two_factor_recovery_codes' => null,
            'two_factor_confirmed_at' => null,
            'mfa_methods' => null,
        ]);

        MfaDisabledEvent::dispatch($user);

        // Log MFA disabled event
        $this->authLogService->logAuthenticationEvent(
            $user,
            'mfa_disabled',
            [],
            $request
        );

        return response()->json([
            'success' => true,
            'data' => [
                'mfa_enabled' => false,
                'methods' => [],
            ],
            'message' => 'MFA disabled successfully',
        ]);
    }

    private function verifySecondFactor(User $user, ?string $code): bool
    {
        if (! $code) {
            return false;
        }

        return $this->mfaCodeVerifier->verifyTotpCode($user, $code)
            || $this->mfaCodeVerifier->verifyAndConsumeRecoveryCode($user, $code);
    }

    private function mfaRequiredByOrganizationResponse(): JsonResponse
    {
        return response()->json([
            'error' => 'mfa_required_by_organization',
            'error_description' => 'Your organization requires multi-factor authentication, so it cannot be disabled.',
        ], 403);
    }

    private function invalidSecondFactorResponse(): JsonResponse
    {
        return response()->json([
            'error' => 'authentication_failed',
            'error_description' => 'Invalid TOTP or recovery code.',
        ], 401);
    }
}
