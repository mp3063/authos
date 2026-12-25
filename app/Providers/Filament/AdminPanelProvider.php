<?php

namespace App\Providers\Filament;

use App\Filament\Auth\ExistingTotpAuthentication;
use App\Filament\Forms\JsonEncodedNestedValuesStateCast;
use App\Filament\Pages\Auth\EditProfile;
use App\Filament\Pages\Auth\Login;
use App\Filament\Pages\Auth\Register;
use App\Filament\Pages\Auth\RequestPasswordReset;
use App\Filament\Pages\Auth\ResetPassword;
use App\Filament\Pages\Dashboard;
use App\Http\Middleware\EndStaleWebSessions;
use App\Http\Middleware\EnsureOrganizationMfaIsSetUp;
use App\Http\Middleware\SecurityHeaders;
use App\Http\Middleware\SetPermissionContext;
use Filament\Actions\Action;
use Filament\Forms\Components\KeyValue;
use Filament\Http\Middleware\Authenticate;
use Filament\Http\Middleware\AuthenticateSession;
use Filament\Http\Middleware\DisableBladeIconComponents;
use Filament\Http\Middleware\DispatchServingFilamentEvent;
use Filament\Navigation\NavigationGroup;
use Filament\Panel;
use Filament\PanelProvider;
use Filament\Support\Colors\Color;
use Illuminate\Cookie\Middleware\AddQueuedCookiesToResponse;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\View\Middleware\ShareErrorsFromSession;

class AdminPanelProvider extends PanelProvider
{
    public function boot(): void
    {
        KeyValue::configureUsing(fn (KeyValue $field): KeyValue => $field->stateCast(app(JsonEncodedNestedValuesStateCast::class)));
    }

    public function panel(Panel $panel): Panel
    {
        try {
            return $panel
                ->id('admin')
                ->path('admin')
                ->default()
                ->strictAuthorization()
                ->login(Login::class)
                ->registration(Register::class)
                ->passwordReset(RequestPasswordReset::class, ResetPassword::class)
                ->profile(EditProfile::class)
                ->emailVerification()
                ->multiFactorAuthentication([ExistingTotpAuthentication::make()], isRequired: true)
                ->multiFactorAuthenticationRequiredMiddlewareName(EnsureOrganizationMfaIsSetUp::class)
                ->colors([
                    'primary' => Color::Blue,
                    'gray' => Color::Slate,
                    'success' => Color::Green,
                    'warning' => Color::Amber,
                    'danger' => Color::Red,
                    'info' => Color::Sky,
                ])
                ->brandName('AuthOS')
                ->userMenuItems([
                    Action::make('connectedAccounts')
                        ->label('Connected accounts')
                        ->icon('heroicon-o-link')
                        ->url(fn (): string => route('account.connections')),
                ])
                ->viteTheme('resources/css/filament/admin/theme.css')
                ->pages([
                    Dashboard::class,
                ])
                ->navigationGroups([
                    NavigationGroup::make()
                        ->label('Dashboard')
                        ->icon('heroicon-o-home')
                        ->collapsible(false),
                    NavigationGroup::make()
                        ->label('User Management')
                        ->icon('heroicon-o-users')
                        ->collapsible()
                        ->collapsed(),
                    NavigationGroup::make()
                        ->label('OAuth Management')
                        ->icon('heroicon-o-key')
                        ->collapsible()
                        ->collapsed(),
                    NavigationGroup::make()
                        ->label('Security & Monitoring')
                        ->icon('heroicon-o-shield-check')
                        ->collapsible()
                        ->collapsed(),
                    NavigationGroup::make()
                        ->label('Access Control')
                        ->icon('heroicon-o-lock-closed')
                        ->collapsible()
                        ->collapsed(),
                    NavigationGroup::make()
                        ->label('Integration')
                        ->icon('heroicon-o-puzzle-piece')
                        ->collapsible()
                        ->collapsed(),
                    NavigationGroup::make()
                        ->label('Enterprise')
                        ->icon('heroicon-o-building-office')
                        ->collapsible()
                        ->collapsed(),
                    NavigationGroup::make()
                        ->label('System')
                        ->icon('heroicon-o-cog-6-tooth')
                        ->collapsible()
                        ->collapsed(),
                ])
                ->middleware([
                    SecurityHeaders::class,
                    EncryptCookies::class,
                    AddQueuedCookiesToResponse::class,
                    StartSession::class,
                    EndStaleWebSessions::class,
                    AuthenticateSession::class,
                    ShareErrorsFromSession::class,
                    PreventRequestForgery::class,
                    SubstituteBindings::class,
                    DisableBladeIconComponents::class,
                    DispatchServingFilamentEvent::class,
                ])
                ->authMiddleware([
                    Authenticate::class,
                    SetPermissionContext::class,
                ], isPersistent: true)
                ->persistentMiddleware([EnsureOrganizationMfaIsSetUp::class])
                ->plugins([
                    // MFA and security plugins will be added here
                ])
                ->discoverResources(in: app_path('Filament/Resources'), for: 'App\\Filament\\Resources')
                ->discoverPages(in: app_path('Filament/Pages'), for: 'App\\Filament\\Pages')
                ->discoverWidgets(in: app_path('Filament/Widgets'), for: 'App\\Filament\\Widgets');
        } catch (\Throwable $e) {
            \Log::error('AdminPanelProvider error: '.$e->getMessage());
            \Log::error('Stack trace: '.$e->getTraceAsString());
            throw $e;
        }
    }
}
