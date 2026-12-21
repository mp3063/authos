<?php

namespace App\Rules;

use App\Services\OAuth\ApplicationOrigins;
use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;
use Override;

class AllowedOrigin implements ValidationRule
{
    /**
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     */
    #[Override]
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value) || ApplicationOrigins::strictOrigin($value) === null) {
            $fail('Enter an origin such as https://app.example.com.');
        }
    }
}
