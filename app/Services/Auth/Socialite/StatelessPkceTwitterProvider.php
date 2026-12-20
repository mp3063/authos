<?php

namespace App\Services\Auth\Socialite;

use Laravel\Socialite\Two\TwitterProvider;

class StatelessPkceTwitterProvider extends TwitterProvider
{
    protected $usesPKCE = false;

    /**
     * @return array<string, mixed>
     */
    protected function getCodeFields($state = null)
    {
        return array_merge(parent::getCodeFields($state), array_intersect_key($this->parameters, ['state' => true]));
    }
}
