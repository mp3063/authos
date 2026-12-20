# authos/laravel-socialite

Socialite provider for signing in to AuthOS from a Laravel app (confidential, server-side clients using a client secret). Endpoints come from `{issuer}/.well-known/openid-configuration` and are cached for one hour; a document that does not name the issuer or lacks the authorize, token or userinfo endpoint is not cached and throws `Authos\Socialite\AuthosDiscoveryException`. PKCE (`S256`) is on, except after `stateless()`, which keeps nothing in the session and so cannot hold a code verifier.

## Install

```bash
composer require authos/laravel-socialite
```

The service provider is auto-discovered and registers the `authos` driver.

## Configure

`config/services.php`:

```php
'authos' => [
    'issuer' => env('AUTHOS_ISSUER'),
    'client_id' => env('AUTHOS_CLIENT_ID'),
    'client_secret' => env('AUTHOS_CLIENT_SECRET'),
    'redirect' => env('AUTHOS_REDIRECT_URI'),
],
```

Register the application in the AuthOS admin panel with the same redirect URI (and any post-logout redirect URI).

## Sign in

```php
Route::get('/auth/redirect', fn () => Socialite::driver('authos')->redirect());

Route::get('/auth/callback', function () {
    $user = Socialite::driver('authos')->user();

    $user->getId();     // sub
    $user->getName();
    $user->getEmail();
    $user->getAvatar(); // picture, null when unset
    $user->id_token;    // keep it to sign the user out of AuthOS later
});
```

Scopes default to `openid profile email`.

## Sign out

Store `$user->id_token` in the session at sign-in, then redirect to AuthOS:

```php
return redirect(Socialite::driver('authos')->logoutUrl($idToken, 'https://app.example.com/signed-out'));
```

The post-logout redirect URI must exactly match one registered for the application in AuthOS.

## Tests

```bash
composer install && vendor/bin/phpunit
```
