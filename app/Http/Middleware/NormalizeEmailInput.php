<?php

namespace App\Http\Middleware;

use App\Models\User;
use Illuminate\Foundation\Http\Middleware\TransformsRequest;

class NormalizeEmailInput extends TransformsRequest
{
    protected function transform($key, $value): mixed
    {
        return is_string($value) && preg_match('/^(invitations\.\d+\.)?email$/', $key) === 1
            ? User::normalizeEmail($value)
            : $value;
    }
}
