<?php

namespace App\Services\Auth;

use App\Events\MfaEnabledEvent;
use App\Mail\MfaSetupConfirmation;
use App\Models\User;
use App\Services\AuthenticationLogService;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Support\Facades\Mail;
use PragmaRX\Google2FA\Google2FA;

class TotpEnrollment
{
    public function __construct(
        protected MfaCodeVerifier $codeVerifier,
        protected AuthenticationLogService $authLogService,
        protected MfaSetupTokenIssuer $setupTokenIssuer,
    ) {}

    /**
     * @return array{secret: string, qr_code_url: string}
     */
    public function begin(User $user): array
    {
        $secret = (new Google2FA)->generateSecretKey(16);

        $user->update(['two_factor_secret' => encrypt($secret)]);

        return $this->describe($user, $secret);
    }

    /**
     * @return ?array{secret: string, qr_code_url: string}
     */
    public function pending(User $user): ?array
    {
        if ($user->hasMfaEnabled() || ! $user->two_factor_secret) {
            return null;
        }

        try {
            return $this->describe($user, decrypt($user->two_factor_secret));
        } catch (DecryptException) {
            return null;
        }
    }

    /**
     * @return ?list<string>
     */
    public function confirm(User $user, string $code): ?array
    {
        if (! $this->codeVerifier->verifyTotpCode($user, $code)) {
            return null;
        }

        $recoveryCodes = $this->generateRecoveryCodes();

        $user->update([
            'mfa_methods' => ['totp'],
            'two_factor_recovery_codes' => $recoveryCodes,
            'two_factor_confirmed_at' => now(),
        ]);

        MfaEnabledEvent::dispatch($user);
        Mail::to($user)->send(new MfaSetupConfirmation($user, ['totp']));
        $this->authLogService->logAuthenticationEvent($user, 'mfa_enabled');
        $this->setupTokenIssuer->revokeOutstanding($user);

        return $recoveryCodes;
    }

    /**
     * @return list<string>
     */
    public function generateRecoveryCodes(): array
    {
        $alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';

        return array_map(
            fn (): string => implode('', array_map(fn (): string => $alphabet[random_int(0, 35)], range(1, 8))),
            range(1, 8),
        );
    }

    /**
     * @return array{secret: string, qr_code_url: string}
     */
    private function describe(User $user, string $secret): array
    {
        return [
            'secret' => $secret,
            'qr_code_url' => (new Google2FA)->getQRCodeUrl(config('app.name', 'Auth Service'), $user->email, $secret),
        ];
    }
}
