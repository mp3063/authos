<?php

namespace App\Services\OAuth;

use App\Models\Application;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use LogicException;

class ApplicationClientSync
{
    public function create(Application $application, ?string $plainSecret): Client
    {
        return Passport::client()->newQuery()->forceCreate([
            ...$this->attributes($application),
            'secret' => $plainSecret,
            'personal_access_client' => false,
        ]);
    }

    public function sync(Application $application): void
    {
        $client = $this->find($application);

        if ($client === null) {
            return;
        }

        $client->forceFill($this->attributes($application));

        if ($application->isPublicClient()) {
            $client->secret = null;
        } elseif ($application->plainSecret !== null) {
            $client->secret = $application->plainSecret;
        }

        $client->save();
    }

    public function rotateSecret(Application $application): string
    {
        if ($application->isPublicClient()) {
            throw new LogicException('A public client has no secret to rotate.');
        }

        $plainSecret = Str::random(64);

        $application->plainSecret = $plainSecret;
        $this->sync($application);
        $this->deleteTokens($application);
        $application->touch();

        return $plainSecret;
    }

    public function delete(Application $application): void
    {
        $client = $this->find($application);

        if ($client === null) {
            return;
        }

        $this->deleteTokens($application);
        $client->authCodes()->delete();
        $client->delete();
    }

    private function deleteTokens(Application $application): void
    {
        $client = $this->find($application);

        if ($client === null) {
            return;
        }

        Passport::refreshTokenModel()::query()
            ->whereIn('access_token_id', $client->tokens()->select('id'))
            ->delete();
        $client->tokens()->delete();
    }

    /**
     * @param  array<int, string>  $allowedGrantTypes
     * @return array<int, string>
     */
    public static function clientGrantTypes(array $allowedGrantTypes, bool $isPublicClient = false): array
    {
        $supported = $isPublicClient ? ['authorization_code', 'refresh_token'] : ['authorization_code', 'client_credentials', 'password', 'refresh_token'];
        $grantTypes = array_values(array_intersect($allowedGrantTypes, $supported));

        if ($grantTypes === []) {
            return ['authorization_code', 'refresh_token'];
        }

        if (array_intersect($grantTypes, ['authorization_code', 'password']) !== []) {
            $grantTypes[] = 'refresh_token';
        }

        return array_values(array_unique($grantTypes));
    }

    /**
     * @param  ?array<int, string>  $scopes
     * @return ?array<int, string>
     */
    public static function clientScopes(?array $scopes): ?array
    {
        return $scopes === null || $scopes === [] ? null : array_values($scopes);
    }

    /**
     * @return array{name: string, redirect: string, password_client: bool, revoked: bool, grant_types: array<int, string>, scopes: ?array<int, string>}
     */
    private function attributes(Application $application): array
    {
        $organization = $application->organization()->withTrashed()->first();

        return [
            'grant_types' => self::clientGrantTypes($application->allowed_grant_types ?? [], $application->isPublicClient()),
            'scopes' => self::clientScopes($application->scopes),
            'name' => $application->name,
            'redirect' => implode(',', $application->redirect_uris ?? []),
            'password_client' => ! $application->isPublicClient() && in_array('password', $application->allowed_grant_types ?? [], true),
            'revoked' => ! $application->is_active || $organization === null || ! $organization->is_active || $organization->trashed(),
        ];
    }

    private function find(Application $application): ?Client
    {
        return Passport::client()->newQuery()->find($application->passport_client_id);
    }
}
