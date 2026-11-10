<?php

namespace App\OAuth;

use Laravel\Passport\Passport;
use RuntimeException;

class SigningKey
{
    public static function publicKeyPem(): string
    {
        return self::read('public');
    }

    public static function privateKeyPem(): string
    {
        return self::read('private');
    }

    public static function kid(): string
    {
        return 'authos-'.md5(self::publicKeyPem());
    }

    private static function read(string $type): string
    {
        $key = str_replace('\\n', "\n", config("passport.{$type}_key") ?? '');

        if ($key !== '') {
            return $key;
        }

        $path = Passport::keyPath('oauth-'.$type.'.key');
        $contents = is_file($path) ? file_get_contents($path) : false;

        if ($contents === false) {
            throw new RuntimeException("The OAuth {$type} key is not available.");
        }

        return $contents;
    }
}
