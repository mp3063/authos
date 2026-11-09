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
        $application->client_secret = $plainSecret;
        $application->save();

        return $plainSecret;
    }

    public function delete(Application $application): void
    {
        $client = $this->find($application);

        if ($client === null) {
            return;
        }

        Passport::refreshTokenModel()::query()
            ->whereIn('access_token_id', $client->tokens()->select('id'))
            ->delete();
        $client->tokens()->delete();
        $client->authCodes()->delete();
        $client->delete();
    }

    /**
     * @return array{name: string, redirect: string, password_client: bool, revoked: bool}
     */
    private function attributes(Application $application): array
    {
        return [
            'name' => $application->name,
            'redirect' => implode(',', $application->redirect_uris ?? []),
            'password_client' => ! $application->isPublicClient() && in_array('password', $application->allowed_grant_types ?? [], true),
            'revoked' => ! $application->is_active || $application->organization()->withTrashed()->first()?->trashed() === true,
        ];
    }

    private function find(Application $application): ?Client
    {
        return Passport::client()->newQuery()->find($application->passport_client_id);
    }
}
