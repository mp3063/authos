<?php

namespace App\Services\Auth;

use App\Enums\LoginResult;
use App\Models\User;
use Illuminate\Http\JsonResponse;

final readonly class LoginOutcome
{
    public function __construct(
        public LoginResult $result,
        public ?User $user = null,
        public ?JsonResponse $blockedResponse = null,
    ) {}
}
