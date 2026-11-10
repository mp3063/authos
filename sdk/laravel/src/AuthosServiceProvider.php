<?php

namespace Authos\Socialite;

use Illuminate\Support\ServiceProvider;
use Laravel\Socialite\Contracts\Factory;

class AuthosServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        $this->app->make(Factory::class)->extend('authos', function ($app) {
            $config = $app['config']['services.authos'];

            return new AuthosProvider(
                $app['request'],
                $config['issuer'],
                $config['client_id'],
                $config['client_secret'],
                $config['redirect'],
                $config['guzzle'] ?? [],
            );
        });
    }
}
