<?php

namespace App\Services\Auth;

class AuthorizeReturnTo
{
    public static function sanitize(mixed $url): ?string
    {
        if (! is_string($url) || $url === '' || preg_match('/[\\\\\x00-\x20\x7f]/', $url)) {
            return null;
        }

        $origin = rtrim((string) config('app.url'), '/');

        if (str_starts_with($url, '/') && ! str_starts_with($url, '//')) {
            $url = $origin.$url;
        }

        $target = parse_url($url);
        $app = parse_url($origin);

        if (! is_array($target) || ! is_array($app) || isset($target['user']) || isset($target['pass'])) {
            return null;
        }

        $targetOrigin = self::originOf($target);

        return $targetOrigin !== null && $targetOrigin === self::originOf($app) && ($target['path'] ?? '') === '/oauth/authorize'
            ? $url
            : null;
    }

    /**
     * @param  array<string, int|string>  $parts
     */
    private static function originOf(array $parts): ?string
    {
        if (! isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        $scheme = strtolower((string) $parts['scheme']);
        $port = $parts['port'] ?? match ($scheme) {
            'https' => 443,
            'http' => 80,
            default => null,
        };

        return $port === null ? null : $scheme.'://'.strtolower((string) $parts['host']).':'.$port;
    }
}
