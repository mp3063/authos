<?php

namespace App\OAuth;

use App\Models\Application;
use DateTimeImmutable;

class ClientTokenLifetime
{
    public function clampAccessToken(string $clientId, DateTimeImmutable $expiry): DateTimeImmutable
    {
        return $this->clamp($expiry, $this->seconds($clientId, 'token_lifetime'));
    }

    public function clampRefreshToken(string $clientId, DateTimeImmutable $expiry): DateTimeImmutable
    {
        return $this->clamp($expiry, $this->seconds($clientId, 'refresh_token_lifetime'));
    }

    private function clamp(DateTimeImmutable $expiry, ?int $seconds): DateTimeImmutable
    {
        if ($seconds === null || $seconds <= 0) {
            return $expiry;
        }

        $limit = (new DateTimeImmutable)->modify("+{$seconds} seconds");

        return $limit < $expiry ? $limit : $expiry;
    }

    private function seconds(string $clientId, string $key): ?int
    {
        $application = Application::query()->where('passport_client_id', $clientId)->with('organization')->first();

        if ($application === null) {
            return null;
        }

        $seconds = $application->settings[$key] ?? $application->organization?->settings['oauth'][$key] ?? null;

        return is_numeric($seconds) ? (int) $seconds : null;
    }
}
