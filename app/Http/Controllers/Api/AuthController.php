<?php

namespace App\Http\Controllers\Api;

use App\Enums\LoginResult;
use App\Http\Controllers\Controller;
use App\Http\Requests\Auth\LoginRequest;
use App\Mail\WelcomeEmail;
use App\Models\Organization;
use App\Models\User;
use App\Rules\MemberPassword;
use App\Services\Auth\EmailConfirmation;
use App\Services\Auth\MemberSignUp;
use App\Services\Auth\MfaChallengeStore;
use App\Services\Auth\MfaSetupTokenIssuer;
use App\Services\Auth\PasswordLogin;
use App\Services\Auth\SignUpOffer;
use App\Services\Auth\SignUpRefused;
use App\Services\Auth\WebSignIn;
use App\Services\AuthenticationLogService;
use Exception;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Laravel\Passport\Token;

class AuthController extends Controller
{
    public function __construct(
        protected AuthenticationLogService $authLogService,
        protected MfaChallengeStore $mfaChallenges,
        protected MfaSetupTokenIssuer $mfaSetupTokens,
        protected PasswordLogin $passwordLogin,
        protected EmailConfirmation $emailConfirmation,
    ) {}

    /**
     * User registration endpoint
     */
    public function register(Request $request): JsonResponse
    {
        [$slug, $token] = [$request->input('organization_slug'), $request->input('invitation_token')];
        $offer = is_string($token) ? SignUpOffer::fromInvitation($token) : null;
        $organization = $offer->organization ?? (is_string($slug) ? Organization::where('slug', $slug)->first() : null);

        $validated = $request->validate([
            'name' => 'required|string|max:255',
            'email' => 'required|email|unique:users,email',
            'password' => ['required', 'string', 'confirmed', MemberPassword::for($organization)],
            'terms_accepted' => 'required|accepted',
            'invitation_token' => 'sometimes|string',
            'organization_slug' => ['sometimes', 'string', Rule::exists('organizations', 'slug')->withoutTrashed()],
            'profile' => 'sometimes|array',
        ]);

        if (isset($validated['invitation_token']) && $offer === null) {
            throw ValidationException::withMessages(['invitation_token' => 'This invitation is not valid or has expired.']);
        }

        if ($offer?->invitation !== null && User::normalizeEmail($validated['email']) !== $offer->invitation->email) {
            throw ValidationException::withMessages(['email' => 'The invitation is for a different email address.']);
        }

        $organizationId = $offer?->organization->id;
        if ($offer === null && isset($validated['organization_slug'])) {
            $organizationId = $organization?->id;

            // Check organization registration settings
            if ($organization && ! $organization->allowsRegistration()) {
                return response()->json([
                    'message' => 'Registration is not allowed for this organization',
                    'error' => 'registration_disabled',
                    'error_description' => 'This organization does not allow new user registration.',
                ], 403);
            }
        }

        try {
            $user = DB::transaction(function () use ($validated, $organizationId, $offer): User {
                $user = User::create([
                    'name' => $validated['name'],
                    'email' => $validated['email'],
                    'password' => Hash::make($validated['password']),
                    'organization_id' => $organizationId,
                    'profile' => $validated['profile'] ?? [],
                    'email_verified_at' => $offer?->invitation === null ? null : now(),
                ]);

                app(MemberSignUp::class)->complete($user, $offer);

                return $user;
            });
        } catch (SignUpRefused $refusal) {
            throw ValidationException::withMessages(['invitation_token' => $refusal->getMessage()]);
        }

        // Log registration event
        $this->authLogService->logAuthenticationEvent(
            $user,
            'user_registered',
            [],
            $request
        );

        if ($user->must_confirm_email) {
            $this->emailConfirmation->sendLink($user);

            return response()->json([
                'message' => EmailConfirmation::MESSAGE,
                'email_confirmation_required' => true,
                'user' => $this->registeredUser($user),
            ], 201);
        }

        // Send welcome email
        Mail::to($user)->send(new WelcomeEmail($user));

        if ($user->mustSetUpMfa()) {
            return $this->mfaSetupRequiredResponse($user, $request);
        }

        $this->authLogService->logAuthenticationEvent($user, 'login_success', ['method' => 'registration'], $request);

        // Generate access token using Laravel Passport
        $tokenResult = $user->createToken('API Access Token', ['openid', 'profile', 'email']);
        $token = $tokenResult->token;

        return response()->json([
            'user' => $this->registeredUser($user),
            'token' => [
                'access_token' => $tokenResult->accessToken,
                'token_type' => 'Bearer',
                'expires_at' => $token->expires_at,
            ],
            'scopes' => 'openid profile email',
        ], 201);
    }

    /**
     * @return array<string, mixed>
     */
    private function registeredUser(User $user): array
    {
        return [
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'organization_id' => $user->organization_id,
            'profile' => $user->profile ?? [],
            'is_active' => $user->is_active ?? true,
            'email_verified_at' => $user->email_verified_at,
            'mfa_enabled' => $user->hasMfaEnabled(),
            'created_at' => $user->created_at,
        ];
    }

    /**
     * User login endpoint with event-driven security
     */
    public function login(LoginRequest $request): JsonResponse
    {
        $clientId = $request->input('client_id');

        $outcome = $this->passwordLogin->attempt(
            $request,
            $request->input('email'),
            $request->input('password'),
            $clientId,
            [
                'scopes' => implode(' ', $request->getScopes()),
                'grant_type' => 'password',
            ]
        );

        $user = $outcome->user;

        $earlyResponse = match ($outcome->result) {
            LoginResult::Blocked => throw new HttpResponseException($outcome->blockedResponse),
            LoginResult::InvalidCredentials => response()->json([
                'message' => 'Invalid credentials',
                'error' => 'invalid_grant',
                'error_description' => 'The provided credentials are incorrect.',
            ], 401),
            LoginResult::Inactive => WebSignIn::inactiveResponse(),
            LoginResult::EmailConfirmationRequired => EmailConfirmation::response(),
            LoginResult::MfaSetupRequired => $this->mfaSetupRequiredResponse($user, $request),
            LoginResult::MfaRequired => response()->json([
                'message' => 'Multi-factor authentication is required',
                'mfa_required' => true,
                'challenge_token' => $this->mfaChallenges->create($user, $request->safe(['scopes'])),
                'available_methods' => $user->getMfaMethods(),
            ], 202),
            LoginResult::Success => null,
        };

        if ($earlyResponse !== null) {
            return $earlyResponse;
        }

        $scopes = $request->getScopes();
        $tokenResult = $user->createToken('API Access Token', $scopes);
        $token = $tokenResult->token;

        $this->passwordLogin->completeSuccessfulLogin($request, $user, $clientId, $scopes);

        return response()->json([
            'user' => [
                'id' => $user->id,
                'name' => $user->name,
                'email' => $user->email,
                'organization_id' => $user->organization_id,
            ],
            'access_token' => $tokenResult->accessToken,
            'token_type' => 'Bearer',
            'expires_at' => $token->expires_at,
            'refresh_token' => null,
            'scopes' => implode(' ', $scopes),
        ]);
    }

    /**
     * User logout endpoint
     */
    public function logout(Request $request): JsonResponse
    {
        $user = Auth::guard('api')->user();

        if ($user) {
            $token = $user->token();

            if ($token && $token->id) {
                $token->revoke();
            }

            $this->authLogService->logAuthenticationEvent(
                $user,
                'logout',
                [],
                $request
            );
        }

        return response()->json([
            'message' => 'Successfully logged out',
        ]);
    }

    /**
     * Get authenticated user info
     */
    public function user(Request $request): JsonResponse
    {
        // Check token expiration before proceeding
        $authHeader = $request->header('Authorization');
        if ($authHeader && str_starts_with($authHeader, 'Bearer ')) {
            $tokenValue = substr($authHeader, 7);

            try {
                // Decode JWT to get the JTI (JWT ID)
                $tokenParts = explode('.', $tokenValue);
                if (count($tokenParts) === 3) {
                    $payload = json_decode(base64_decode($tokenParts[1]), true);
                    $jti = $payload['jti'] ?? null;

                    if ($jti) {
                        $token = Token::where('id', $jti)->first();

                        if ($token?->expires_at?->isPast()) {
                            return response()->json([
                                'error' => 'token_expired',
                                'error_description' => 'Token has expired',
                            ], 401);
                        }
                    }
                }
            } catch (Exception) {
                // If we can't check the token, continue with normal flow
            }
        }

        $user = Auth::guard('api')->user();

        // Load relationships
        $user->load(['organization', 'roles.permissions']);

        $responseData = [
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'organization' => $user->organization ? [
                'id' => $user->organization->id,
                'name' => $user->organization->name,
                'slug' => $user->organization->slug,
            ] : null,
            'roles' => $user->roles->pluck('name'),
            'permissions' => $user->getAllPermissions()->pluck('name'),
            'profile' => $user->profile ?? [],
            'email_verified_at' => $user->email_verified_at,
            'mfa_enabled' => $user->hasMfaEnabled(),
            'is_active' => $user->is_active,
            'created_at' => $user->created_at,
            'updated_at' => $user->updated_at,
        ];

        // Add social provider fields if user is a social user
        if ($user->isSocialUser()) {
            $responseData['provider'] = $user->provider;
            $responseData['is_social_user'] = true;
        }

        return response()->json($responseData);
    }

    public function refresh(): JsonResponse
    {
        return response()->json([
            'error' => 'endpoint_retired',
            'error_description' => 'Refresh tokens are issued and refreshed only by POST /oauth/token with grant_type=refresh_token.',
        ], 410);
    }

    /**
     * Revoke access token
     */
    public function revoke(Request $request): JsonResponse
    {
        $user = Auth::guard('api')->user();

        if ($user) {
            // Use provided token_id if available, otherwise current user's token
            $tokenId = $request->token_id;
            if (! $tokenId) {
                $token = $user->token();
                $tokenId = $token ? $token->id : null;
            }

            $ownToken = $tokenId ? $user->tokens()->find($tokenId) : null;
            if ($ownToken !== null) {
                $ownToken->revoke();

                $this->authLogService->logAuthenticationEvent(
                    $user,
                    'token_revoked',
                    ['token_id' => $tokenId],
                    $request
                );
            }
        }

        return response()->json([
            'message' => 'Token revoked successfully',
        ]);
    }

    private function mfaSetupRequiredResponse(User $user, Request $request): JsonResponse
    {
        $this->authLogService->logAuthenticationEvent(
            $user,
            'mfa_setup_required',
            ['client_id' => $request->input('client_id')],
            $request
        );

        return response()->json([
            'message' => 'Your organization requires multi-factor authentication. Set it up to continue.',
            'error' => 'mfa_setup_required',
            ...$this->mfaSetupTokens->issue($user),
        ], 403);
    }
}
