<?php

namespace App\Services\Auth;

use App\Models\Organization;

final readonly class SignUpOffer
{
    private function __construct(
        public Organization $organization,
    ) {}

    public static function fromSlug(mixed $slug): ?self
    {
        $organization = is_string($slug) && $slug !== '' ? Organization::where('slug', $slug)->first() : null;

        return $organization?->allowsRegistration() ? new self($organization) : null;
    }
}
