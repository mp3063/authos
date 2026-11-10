<?php

namespace App\Services\Auth;

use App\Models\OAuthClient;
use App\Models\OrganizationBranding;
use Illuminate\Http\Request;
use Illuminate\Support\Str;

class LoginBrandingResolver
{
    public function forRequest(Request $request): ?OrganizationBranding
    {
        $clientId = $request->query('client_id') ?? $this->intendedClientId($request);

        if (! is_string($clientId) || ! Str::isUuid($clientId)) {
            return null;
        }

        $application = OAuthClient::query()
            ->with('application.organization.branding')
            ->find($clientId)
            ?->application;

        return $application?->is_active ? $application->organization?->branding : null;
    }

    private function intendedClientId(Request $request): ?string
    {
        $intended = $request->session()->get('url.intended');

        if (! is_string($intended) || parse_url($intended, PHP_URL_PATH) !== '/oauth/authorize') {
            return null;
        }

        parse_str((string) parse_url($intended, PHP_URL_QUERY), $query);

        return is_string($query['client_id'] ?? null) ? $query['client_id'] : null;
    }
}
