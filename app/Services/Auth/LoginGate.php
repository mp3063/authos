<?php

namespace App\Services\Auth;

use App\Events\Auth\LoginAttempted;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class LoginGate
{
    /**
     * @param  array<string, mixed>  $metadata
     */
    public function blockedResponse(Request $request, string $email, ?string $clientId, array $metadata = []): ?JsonResponse
    {
        try {
            LoginAttempted::dispatch($email, $request->ip(), $request->userAgent(), $clientId, $metadata);
        } catch (HttpResponseException $e) {
            $response = $e->getResponse();

            if (! $response instanceof JsonResponse) {
                throw $e;
            }

            return $response;
        }

        return null;
    }

    public static function blockedMessage(JsonResponse $blockedResponse): string
    {
        $message = $blockedResponse->getData(true)['message'] ?? null;

        return is_string($message) && $message !== '' ? $message : 'Too many attempts. Please try again later.';
    }
}
