<?php

namespace App\Services;

use Closure;
use Illuminate\Support\Facades\URL;

class CanonicalUrl
{
    /**
     * Run the callback with every generated URL starting at APP_URL, because the host of a request can be forged.
     *
     * @template T
     *
     * @param  Closure(): T  $callback
     * @return T
     */
    public static function make(Closure $callback): mixed
    {
        $root = (string) config('app.url');
        URL::useOrigin($root);
        URL::forceScheme(parse_url($root, PHP_URL_SCHEME) ?: null);

        try {
            return $callback();
        } finally {
            URL::useOrigin(null);
            URL::forceScheme(null);
        }
    }
}
