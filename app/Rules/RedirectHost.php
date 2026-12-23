<?php

namespace App\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;
use Override;

class RedirectHost implements ValidationRule
{
    private const LABEL = '[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?';

    /**
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     */
    #[Override]
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value) || ! preg_match('/^'.self::LABEL.'(\.'.self::LABEL.')*$/iD', $value)) {
            $fail('Enter a host name such as example.com. Its subdomains are included; wildcards, ports and paths are not possible.');
        }
    }
}
