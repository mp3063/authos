<?php

namespace App\Models\Concerns;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Casts\Attribute;

trait HasEmailAddress
{
    public static function normalizeEmail(string $email): string
    {
        return strtolower(trim($email));
    }

    /**
     * @return Attribute<string, string|null>
     */
    protected function email(): Attribute
    {
        return Attribute::set(fn (?string $email): ?string => $email === null ? null : self::normalizeEmail($email));
    }

    /**
     * The owner of an unconfirmed address may be somebody else, so their mail does not repeat what the user wrote.
     */
    public function mailGreeting(): string
    {
        return $this->email_verified_at === null ? 'Hello,' : "Hello {$this->name},";
    }

    public function scopeForEmail(Builder $query, ?string $email): Builder
    {
        return $query->where('email', self::normalizeEmail((string) $email));
    }
}
