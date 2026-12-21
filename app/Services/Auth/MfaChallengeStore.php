<?php

namespace App\Services\Auth;

use App\Models\User;

class MfaChallengeStore
{
    /**
     * Generate cryptographically secure MFA challenge token
     */
    public function create(User $user, array $context = []): string
    {
        // Generate cryptographically secure random token (64 characters)
        $token = bin2hex(random_bytes(32));

        // SECURITY: Encrypt challenge data to protect against cache compromise (OWASP A02:2021)
        cache()->put(
            $this->key($token),
            encrypt([
                'user_id' => $user->id,
                'session_version' => $user->currentSessionVersion(),
                'ip_address' => request()->ip(),
                'user_agent' => request()->userAgent(),
                'created_at' => now()->toISOString(),
                'attempts' => 0,
                'context' => $context,
            ]),
            now()->addMinutes(5)
        );

        return $token;
    }

    /**
     * Raw encrypted challenge payload; decrypting it is left to the caller so tampering can be detected there.
     */
    public function get(string $token): mixed
    {
        return cache()->get($this->key($token));
    }

    /**
     * The user of a decrypted challenge, unless their sessions were ended after it was created.
     * A deactivated user is returned, so that the caller can say why the sign-in is refused.
     *
     * @param  array<string, mixed>  $challenge
     */
    public function user(array $challenge): ?User
    {
        $user = User::find($challenge['user_id']);

        return $user?->isDeactivated() || $user?->session_version === ($challenge['session_version'] ?? 0) ? $user : null;
    }

    public function recordAttempt(string $token): int
    {
        $key = $this->attemptsKey($token);

        cache()->add($key, 0, now()->addMinutes(5));

        return (int) cache()->increment($key);
    }

    public function forget(string $token): void
    {
        cache()->forget($this->key($token));
        cache()->forget($this->attemptsKey($token));
    }

    private function key(string $token): string
    {
        return "mfa_challenge:{$token}";
    }

    private function attemptsKey(string $token): string
    {
        return "mfa_challenge_attempts:{$token}";
    }
}
