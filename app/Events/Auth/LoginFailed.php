<?php

namespace App\Events\Auth;

use App\Models\User;
use Illuminate\Contracts\Events\ShouldDispatchAfterCommit;
use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;

/**
 * Event fired when a login attempt fails
 *
 * This event triggers security responses like failed login recording,
 * intrusion detection, and progressive account lockout.
 */
class LoginFailed implements ShouldDispatchAfterCommit
{
    use Dispatchable, SerializesModels;

    /**
     * Create a new event instance
     *
     * @param  string  $email  The email address that failed to login
     * @param  string  $ipAddress  The IP address of the request
     * @param  string|null  $userAgent  The user agent string
     * @param  string  $reason  The reason for failure (invalid_credentials, account_inactive, etc.)
     * @param  User|null  $user  The user model if found, null if email doesn't exist
     * @param  string|null  $clientId  The OAuth client ID (if applicable)
     * @param  array<string, mixed>  $metadata  Additional metadata
     */
    public function __construct(
        public readonly string $email,
        public readonly string $ipAddress,
        public readonly ?string $userAgent,
        public readonly string $reason,
        public readonly ?User $user = null,
        public readonly ?string $clientId = null,
        public readonly array $metadata = []
    ) {}
}
