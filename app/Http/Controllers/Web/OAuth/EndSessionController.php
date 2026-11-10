<?php

namespace App\Http\Controllers\Web\OAuth;

use App\Http\Controllers\Api\OpenIdController;
use App\Http\Controllers\Controller;
use App\Models\Application;
use App\Models\OAuthClient;
use App\Models\User;
use App\OAuth\SigningKey;
use App\Services\AuthenticationLogService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Str;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Exception as JwtException;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Validator;
use Symfony\Component\HttpFoundation\Response;

class EndSessionController extends Controller
{
    public function __construct(private AuthenticationLogService $authLogService) {}

    public function __invoke(Request $request): Response
    {
        $hint = $request->input('id_token_hint');
        $clientId = $request->input('client_id');

        if ($hint !== null) {
            $audiences = is_string($hint) ? $this->verifiedAudiences($hint) : [];

            if ($audiences === [] || ($clientId !== null && ! in_array($clientId, $audiences, true))) {
                return response()->json(['error' => 'invalid_request', 'error_description' => 'The logout request is invalid.'], 400);
            }

            $clientId ??= $audiences[0];
        }

        $application = $this->application($clientId);
        $this->signOut($request, $application?->client_id);

        $redirectUri = $application?->is_active ? $this->registeredRedirectUri($request, $application) : null;

        if ($redirectUri === null) {
            return response()->view('auth.signed-out');
        }

        $state = $request->input('state');

        if (is_string($state) && $state !== '') {
            $redirectUri .= (str_contains($redirectUri, '?') ? '&' : '?').http_build_query(['state' => $state]);
        }

        return redirect()->away($redirectUri);
    }

    /**
     * @return list<string>
     */
    private function verifiedAudiences(string $hint): array
    {
        try {
            $token = (new Parser(new JoseEncoder))->parse($hint);

            $valid = $token instanceof UnencryptedToken && (new Validator)->validate(
                $token,
                new SignedWith(new Sha256, InMemory::plainText(SigningKey::publicKeyPem())),
                new IssuedBy(OpenIdController::issuer()),
            );
        } catch (JwtException) {
            return [];
        }

        return $valid ? array_values(array_filter((array) $token->claims()->get('aud', []), 'is_string')) : [];
    }

    private function application(mixed $clientId): ?Application
    {
        if (! is_string($clientId) || ! Str::isUuid($clientId)) {
            return null;
        }

        return OAuthClient::query()->with('application')->find($clientId)?->application;
    }

    private function signOut(Request $request, ?string $clientId): void
    {
        $user = Auth::guard('web')->user();

        Auth::guard('web')->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        if ($user instanceof User) {
            $this->authLogService->logAuthenticationEvent($user, 'logout', ['client_id' => $clientId], $request);
        }
    }

    private function registeredRedirectUri(Request $request, Application $application): ?string
    {
        $requested = $request->input('post_logout_redirect_uri');

        return is_string($requested) && in_array($requested, $application->post_logout_redirect_uris ?? [], true) ? $requested : null;
    }
}
