<?php

namespace App\Rules;

use App\Models\Organization;
use App\Models\User;
use Illuminate\Support\Fluent;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Rules\Password;
use Illuminate\Validation\ValidationException;

class MemberPassword
{
    private const int MIN_LENGTH = 8;

    private const int LONGEST_MIN_LENGTH = 128;

    public static function for(User|Organization|null $owner): Password
    {
        $rule = Password::min(self::minLength($owner))->mixedCase()->numbers()->symbols()
            ->when(! app()->environment('testing'), fn (Password $rule) => $rule->uncompromised());
        $max = self::maxLength($owner);

        return $max === null ? $rule : $rule->max($max);
    }

    /**
     * @return array<int, string>
     */
    public static function lengthRules(User|Organization|null $owner): array
    {
        $max = self::maxLength($owner);

        return ['min:'.self::minLength($owner), ...($max === null ? [] : ["max:{$max}"])];
    }

    /**
     * @return array<string, array<int, mixed>>
     */
    public static function policyRules(string $key): array
    {
        return [
            $key => ['sometimes', 'array'],
            "{$key}.min_length" => ['sometimes', 'integer', 'min:6', 'max:'.self::LONGEST_MIN_LENGTH],
            "{$key}.max_length" => ['sometimes', 'integer', 'min:8', 'max:256', Rule::when(fn (Fluent $input): bool => data_get($input, "{$key}.min_length") !== null, "gte:{$key}.min_length")],
            "{$key}.require_uppercase" => ['sometimes', 'boolean'],
            "{$key}.require_lowercase" => ['sometimes', 'boolean'],
            "{$key}.require_numbers" => ['sometimes', 'boolean'],
            "{$key}.require_symbols" => ['sometimes', 'boolean'],
            "{$key}.prevent_common_passwords" => ['sometimes', 'boolean'],
        ];
    }

    /**
     * @param  array<string, mixed>  $sent
     * @return array<string, mixed>
     *
     * @throws ValidationException
     */
    public static function mergePolicy(Organization $organization, array $sent, string $key): array
    {
        $stored = data_get($organization->getAttribute('settings'), 'password_policy');
        $policy = array_merge(is_array($stored) ? $stored : [], $sent);

        if (! isset($sent['min_length']) && ! isset($sent['max_length'])) {
            return $policy;
        }

        $min = filter_var($policy['min_length'] ?? null, FILTER_VALIDATE_INT);
        $max = filter_var($policy['max_length'] ?? null, FILTER_VALIDATE_INT);

        if (is_int($min) && is_int($max) && $max < $min) {
            throw ValidationException::withMessages(["{$key}.max_length" => "The maximum password length ({$max}) is below the minimum ({$min}) for {$organization->name}."]);
        }

        return $policy;
    }

    public static function minLength(User|Organization|null $owner): int
    {
        return max(self::MIN_LENGTH, min(self::LONGEST_MIN_LENGTH, self::length($owner, 'min_length') ?? 0));
    }

    public static function maxLength(User|Organization|null $owner): ?int
    {
        $max = self::length($owner, 'max_length');

        return $max !== null && $max >= self::minLength($owner) ? $max : null;
    }

    private static function length(User|Organization|null $owner, string $key): ?int
    {
        $organization = $owner instanceof User ? $owner->organization : $owner;
        $length = filter_var(data_get($organization?->getAttribute('settings'), "password_policy.{$key}"), FILTER_VALIDATE_INT);

        return is_int($length) ? $length : null;
    }
}
