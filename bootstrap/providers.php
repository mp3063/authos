<?php

use App\Providers\AppServiceProvider;
use App\Providers\AuthorizationServiceProvider;
use App\Providers\EventServiceProvider;
use App\Providers\Filament\AdminPanelProvider;
use App\Providers\TestingServiceProvider;

return [
    TestingServiceProvider::class, // Must be first to override SQLite connection
    AppServiceProvider::class,
    AuthorizationServiceProvider::class,
    EventServiceProvider::class,
    AdminPanelProvider::class,
];
