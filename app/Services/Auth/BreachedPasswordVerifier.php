<?php

namespace App\Services\Auth;

use Illuminate\Support\Collection;
use Illuminate\Validation\NotPwnedVerifier;

class BreachedPasswordVerifier extends NotPwnedVerifier
{
    private int $retryAt = 0;

    /**
     * @param  string  $hashPrefix
     * @return Collection<int, string>
     */
    protected function search($hashPrefix): Collection
    {
        if (now()->timestamp < $this->retryAt) {
            return new Collection;
        }

        $lines = parent::search($hashPrefix);

        // The service has lines for every prefix, so an empty answer means it could not be reached.
        if ($lines->isEmpty()) {
            $this->retryAt = now()->addMinute()->timestamp;
        }

        return $lines;
    }
}
