<?php

namespace App\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;
use Override;

class RedirectUri implements ValidationRule
{
    private const MAX_LENGTH = 2048;

    private const FORBIDDEN_SCHEMES = ['javascript', 'data', 'file', 'vbscript'];

    public function __construct(private readonly bool $allowCustomScheme) {}

    /**
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     */
    #[Override]
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value) || ! preg_match('/^([a-z][a-z0-9+.-]*):/i', $value, $matches)) {
            $fail('The :attribute field must be a valid URL.');

            return;
        }

        if (strlen($value) > self::MAX_LENGTH) {
            $fail('The :attribute field must not be greater than 2048 characters.');

            return;
        }

        if (str_contains($value, ',')) {
            $fail('The :attribute field must not contain a comma.');

            return;
        }

        if (str_contains($value, '#')) {
            $fail('The :attribute field must not contain a fragment.');

            return;
        }

        $scheme = strtolower($matches[1]);

        if (in_array($scheme, ['http', 'https'], true)) {
            $host = parse_url($value, PHP_URL_HOST);
            if (! is_string($host) || $host === '' || filter_var($value, FILTER_VALIDATE_URL) === false) {
                $fail('The :attribute field must be a valid URL.');
            }

            return;
        }

        if (
            ! $this->allowCustomScheme
            || in_array($scheme, self::FORBIDDEN_SCHEMES, true)
            || ! preg_match('/^[a-z][a-z0-9+.-]*\.[a-z0-9+.-]+$/', $scheme)
        ) {
            $fail('The :attribute field must use https, http or, for public clients, a reverse-domain app scheme.');
        }
    }
}
