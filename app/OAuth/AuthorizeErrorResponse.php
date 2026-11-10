<?php

namespace App\OAuth;

use Illuminate\Http\Request;
use Laravel\Passport\Client;
use Symfony\Component\HttpFoundation\Response;

class AuthorizeErrorResponse
{
    /**
     * @param  array{error: string, error_description: string}  $error
     */
    public static function for(Request $request, ?Client $client, array $error): Response
    {
        $redirectUri = $request->query('redirect_uri');

        if ($client === null || ! is_string($redirectUri) || ! in_array($redirectUri, $client->redirect_uris, true)) {
            return response()->json($error, 400);
        }

        $state = $request->query('state');

        if (is_string($state)) {
            $error['state'] = $state;
        }

        $separator = str_contains($redirectUri, '?') ? '&' : '?';

        return redirect()->away($redirectUri.$separator.http_build_query($error, '', '&', PHP_QUERY_RFC3986));
    }
}
