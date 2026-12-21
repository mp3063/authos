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

        $scheme = strtolower($matches[1]);

        $failure = match (true) {
            strlen($value) > self::MAX_LENGTH => 'The :attribute field must not be greater than 2048 characters.',
            str_contains($value, ',') => 'The :attribute field must not contain a comma.',
            str_contains($value, '#') => 'The :attribute field must not contain a fragment.',
            in_array($scheme, ['http', 'https'], true) => $this->webFailure($value),
            default => $this->appSchemeFailure($value, $scheme),
        };

        if ($failure !== null) {
            $fail($failure);
        }
    }

    private function webFailure(string $value): ?string
    {
        $host = parse_url($value, PHP_URL_HOST);

        if (is_string($host) && ! mb_check_encoding($host, 'ASCII')) {
            return 'Enter the host in punycode (xn--…).';
        }

        return is_string($host) && $host !== '' && filter_var($value, FILTER_VALIDATE_URL) !== false
            ? null
            : 'The :attribute field must be a valid URL.';
    }

    private function appSchemeFailure(string $value, string $scheme): ?string
    {
        if (
            ! $this->allowCustomScheme
            || in_array($scheme, self::FORBIDDEN_SCHEMES, true)
            || ! preg_match('/^[a-z][a-z0-9+.-]*\.[a-z0-9+.-]+$/', $scheme)
        ) {
            return 'The :attribute field must use https, http or, for public clients, a reverse-domain app scheme.';
        }

        return in_array(substr($value, strlen($scheme) + 1), ['', '//'], true)
            ? 'The :attribute field must have a path after the app scheme, such as com.example.app:/callback.'
            : null;
    }
}
