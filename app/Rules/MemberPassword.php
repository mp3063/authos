<?php

namespace App\Rules;

use App\Models\Organization;
use App\Models\User;
use Illuminate\Validation\Rules\Password;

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
