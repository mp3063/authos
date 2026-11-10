<?php

use App\Http\Controllers\Api\SocialAuthController;
use App\Http\Controllers\Web\Auth\LoginController;
use App\Http\Controllers\Web\Auth\MfaChallengeController;
use App\Http\Controllers\Web\Auth\MfaSetupController;
use Illuminate\Support\Facades\Route;

Route::get('/', function () {
    return view('welcome');
});

Route::redirect('/docs', '/docs/index.html');

Route::middleware('guest')->group(function () {
    Route::get('/login', [LoginController::class, 'show'])->name('login');
    Route::post('/login', [LoginController::class, 'store'])->middleware('throttle:auth')->name('login.store');
    Route::get('/login/mfa', [MfaChallengeController::class, 'show'])->name('login.mfa');
    Route::post('/login/mfa', [MfaChallengeController::class, 'store'])->middleware('throttle:auth')->name('login.mfa.store');
    Route::get('/mfa/setup', [MfaSetupController::class, 'show'])->name('mfa.setup');
    Route::post('/mfa/setup', [MfaSetupController::class, 'store'])->middleware('throttle:auth')->name('mfa.setup.store');
});

Route::post('/logout', [LoginController::class, 'destroy'])->name('logout');

// Social Authentication routes for web (Filament admin panel)
Route::prefix('auth/social')->group(function () {
    Route::get('/{provider}', [SocialAuthController::class, 'webLogin']);
    Route::get('/{provider}/callback', [SocialAuthController::class, 'webCallback']);
});
