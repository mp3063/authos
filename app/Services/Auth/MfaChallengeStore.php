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
