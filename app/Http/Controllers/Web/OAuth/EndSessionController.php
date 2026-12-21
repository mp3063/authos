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
        if ($request->isMethod('POST') && ! Auth::guard('web')->check()) {
            return $this->retryAsGet($request);
        }

        $hint = $request->input('id_token_hint');
        $clientId = $request->input('client_id');
        $subject = null;

        if ($hint !== null) {
            $verified = is_string($hint) ? $this->verifiedHint($hint) : null;
            $audiences = $verified['aud'] ?? [];

            if ($audiences === [] || ($clientId !== null && ! in_array($clientId, $audiences, true))) {
                return response()->json(['error' => 'invalid_request', 'error_description' => 'The logout request is invalid.'], 400);
            }

            $clientId ??= $audiences[0];
            $subject = $verified['sub'];
        }

        $application = $this->application($clientId);
        $guard = Auth::guard('web');

        if ($guard->check() && $subject !== (string) $guard->id()) {
            return response()->view('auth.confirm-sign-out', [
                'clientId' => $application?->client_id,
                'postLogoutRedirectUri' => $this->stringInput($request, 'post_logout_redirect_uri'),
                'state' => $this->stringInput($request, 'state'),
            ]);
        }

        return $this->endSession($request, $application);
    }

    public function confirm(Request $request): Response
    {
        return $this->endSession($request, $this->application($request->input('client_id')));
    }

    private function endSession(Request $request, ?Application $application): Response
    {
        $this->signOut($request, $application?->client_id);

        $redirectUri = $application?->is_active && $application->organization !== null ? $this->registeredRedirectUri($request, $application) : null;

        if ($redirectUri === null) {
            return response()->view('auth.signed-out');
        }

        $state = $this->stringInput($request, 'state');

        if ($state !== null && $state !== '') {
            $redirectUri .= (str_contains($redirectUri, '?') ? '&' : '?').http_build_query(['state' => $state]);
        }

        return redirect()->away($redirectUri);
    }

    private function retryAsGet(Request $request): Response
    {
        $parameters = array_filter(
            $request->only(['id_token_hint', 'client_id', 'post_logout_redirect_uri', 'state']),
            'is_string',
        );

        return redirect()->to(route('oidc.logout').($parameters === [] ? '' : '?'.http_build_query($parameters)), 303);
    }

    private function stringInput(Request $request, string $key): ?string
    {
        $value = $request->input($key);

        return is_string($value) ? $value : null;
    }

    /**
     * @return array{aud: list<string>, sub: ?string}|null
     */
    private function verifiedHint(string $hint): ?array
    {
        try {
            $token = (new Parser(new JoseEncoder))->parse($hint);

            $valid = $token instanceof UnencryptedToken && (new Validator)->validate(
                $token,
                new SignedWith(new Sha256, InMemory::plainText(SigningKey::publicKeyPem())),
                new IssuedBy(OpenIdController::issuer()),
            );
        } catch (JwtException) {
            return null;
        }

        if (! $valid) {
            return null;
        }

        $subject = $token->claims()->get('sub');

        return [
            'aud' => array_values(array_filter((array) $token->claims()->get('aud', []), 'is_string')),
            'sub' => is_string($subject) ? $subject : null,
        ];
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
