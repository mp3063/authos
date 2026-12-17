<?php

use App\Http\Controllers\Api\ApplicationController;
use App\Http\Controllers\Api\AuthController;
use App\Http\Controllers\Api\BaseApiController;
use App\Http\Controllers\Api\OrganizationController;
use App\Http\Controllers\Api\UserController;
use App\Http\Middleware\ApiMonitoring;
use App\Http\Middleware\ApiResponseCache;
use App\Http\Middleware\CompressResponse;
use App\Models\AuthenticationLog;
use App\Models\CustomDomain;
use App\Models\Invitation;
use App\Models\LdapConfiguration;
use App\Models\Organization;
use App\Models\SocialAccount;
use App\Models\User;
use App\Models\Webhook;
use App\Models\WebhookDelivery;
use App\Services\AuthenticationLogService;
use App\Services\CacheInvalidationService;
use App\Services\CacheWarmingService;
use App\Services\OrganizationAnalyticsService;
use App\Services\PerformanceMonitoringService;
use App\Services\UserManagementService;
use Illuminate\Auth\AuthManager;
use Illuminate\Auth\SessionGuard;
use Illuminate\Cache\CacheManager;
use Illuminate\Cache\Repository;
use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Http\Kernel;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Routing\RouteCollection;
use Illuminate\Routing\Router;
use Illuminate\Support\Arr;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Http\Controllers\AccessTokenController;
use Laravel\Passport\Token;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

/**
 * OPcache Preload Script for Laravel 12 AuthOS
 *
 * This script preloads frequently used classes into OPcache
 * to improve performance by reducing class loading overhead.
 *
 * Usage:
 * Add to php.ini:
 * opcache.preload=/path/to/authos/deployment/php/preload.php
 * opcache.preload_user=www-data
 */

// Require Composer autoloader
require_once __DIR__.'/../../vendor/autoload.php';

/**
 * Preload Laravel framework classes
 */
$laravelClasses = [
    // Core Laravel
    Application::class,
    Kernel::class,
    Request::class,
    Response::class,
    JsonResponse::class,
    Router::class,
    RouteCollection::class,

    // Database
    Model::class,
    Builder::class,
    Illuminate\Database\Eloquent\Collection::class,
    Illuminate\Database\Query\Builder::class,
    Connection::class,

    // Cache
    CacheManager::class,
    Repository::class,

    // Support
    Facade::class,
    Collection::class,
    Str::class,
    Arr::class,

    // Auth
    AuthManager::class,
    SessionGuard::class,
];

/**
 * Preload application models
 */
$appModels = [
    User::class,
    Organization::class,
    App\Models\Application::class,
    AuthenticationLog::class,
    Webhook::class,
    WebhookDelivery::class,
    Invitation::class,
    SocialAccount::class,
    CustomDomain::class,
    LdapConfiguration::class,
];

/**
 * Preload application services
 */
$appServices = [
    UserManagementService::class,
    OrganizationAnalyticsService::class,
    AuthenticationLogService::class,
    CacheInvalidationService::class,
    CacheWarmingService::class,
    PerformanceMonitoringService::class,
];

/**
 * Preload middleware
 */
$middleware = [
    ApiResponseCache::class,
    CompressResponse::class,
    ApiMonitoring::class,
];

/**
 * Preload controllers
 */
$controllers = [
    BaseApiController::class,
    UserController::class,
    ApplicationController::class,
    AuthController::class,
    OrganizationController::class,
];

/**
 * Preload third-party packages
 */
$thirdParty = [
    // Laravel Passport
    Token::class,
    Client::class,
    AccessTokenController::class,

    // Spatie Permission
    Role::class,
    Permission::class,
    PermissionRegistrar::class,
];

// Combine all classes to preload
$classesToPreload = array_merge(
    $laravelClasses,
    $appModels,
    $appServices,
    $middleware,
    $controllers,
    $thirdParty
);

// Preload classes
$preloadedCount = 0;
$failedCount = 0;

foreach ($classesToPreload as $class) {
    try {
        if (class_exists($class)) {
            opcache_compile_file((new ReflectionClass($class))->getFileName());
            $preloadedCount++;
        }
    } catch (Throwable $e) {
        $failedCount++;
        error_log("Preload failed for {$class}: {$e->getMessage()}");
    }
}

// Log preload statistics
error_log("OPcache preload completed: {$preloadedCount} classes preloaded, {$failedCount} failed");
