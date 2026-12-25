<?php

use App\Http\Controllers\Api\OpenIdController;
use App\Http\Controllers\Api\SocialAuthController;
use App\Http\Controllers\Web\AcceptInvitationController;
use App\Http\Controllers\Web\Account\ConfirmPasswordController;
use App\Http\Controllers\Web\Account\ConnectionsController;
use App\Http\Controllers\Web\Auth\ConfirmEmailController;
use App\Http\Controllers\Web\Auth\LoginController;
use App\Http\Controllers\Web\Auth\MfaChallengeController;
use App\Http\Controllers\Web\Auth\MfaSetupController;
use App\Http\Controllers\Web\OAuth\EndSessionController;
use App\Http\Middleware\SignOutDeactivatedUsers;
use Illuminate\Cookie\Middleware\AddQueuedCookiesToResponse;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Route;
use Illuminate\View\Middleware\ShareErrorsFromSession;

Route::get('/', function () {
    return view('welcome');
});

Route::get('/.well-known/openid-configuration', [OpenIdController::class, 'discovery'])
    ->withoutMiddleware([EncryptCookies::class, AddQueuedCookiesToResponse::class, StartSession::class, ShareErrorsFromSession::class, PreventRequestForgery::class]);

Route::redirect('/docs', '/docs/index.html');

Route::middleware('guest')->group(function () {
    Route::get('/login', [LoginController::class, 'show'])->name('login');
    Route::post('/login', [LoginController::class, 'store'])->middleware('throttle:hosted-login')->name('login.store');
    Route::get('/login/mfa', [MfaChallengeController::class, 'show'])->name('login.mfa');
    Route::post('/login/mfa', [MfaChallengeController::class, 'store'])->middleware('throttle:hosted-mfa')->name('login.mfa.store');
    Route::get('/mfa/setup', [MfaSetupController::class, 'show'])->name('mfa.setup');
    Route::post('/mfa/setup', [MfaSetupController::class, 'store'])->middleware('throttle:hosted-mfa-setup')->name('mfa.setup.store');
});

Route::get('/email/confirm/{user}/{hash}', [ConfirmEmailController::class, 'show'])->whereNumber('user')->name('email.confirm');
Route::post('/email/confirm/{user}/{hash}', [ConfirmEmailController::class, 'store'])->whereNumber('user')->middleware('throttle:confirm-email')->name('email.confirm.store');

Route::post('/logout', [LoginController::class, 'destroy'])->name('logout');

Route::get('/invitations/accept/{token}', AcceptInvitationController::class)->middleware(SignOutDeactivatedUsers::class)->name('invitations.accept');

Route::middleware(['auth', SignOutDeactivatedUsers::class])->group(function () {
    Route::get('/account/confirm-password', [ConfirmPasswordController::class, 'show'])->name('password.confirm');
    Route::post('/account/confirm-password', [ConfirmPasswordController::class, 'store'])->middleware('throttle:confirm-password')->name('password.confirm.store');

    Route::prefix('account/connections')->name('account.connections')->group(function () {
        Route::get('/', [ConnectionsController::class, 'index']);
        Route::post('/{provider}', [ConnectionsController::class, 'connect'])->middleware(['password.confirm:password.confirm,900', 'throttle:oauth'])->name('.connect');
        Route::delete('/{provider}', [ConnectionsController::class, 'disconnect'])->middleware('password.confirm:password.confirm,900')->name('.disconnect');
    });
});

Route::match(['get', 'post'], '/oauth/logout', EndSessionController::class)->name('oidc.logout');
Route::post('/oauth/logout/confirm', [EndSessionController::class, 'confirm'])->name('oidc.logout.confirm');

// Social Authentication routes for web (Filament admin panel)
Route::prefix('auth/social')->group(function () {
    Route::get('/{provider}', [SocialAuthController::class, 'webLogin']);
    Route::get('/{provider}/callback', [SocialAuthController::class, 'webCallback']);
});
