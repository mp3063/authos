<?php

namespace App\Http\Controllers\Web\Auth;

use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\Auth\MfaCodeVerifier;
use App\Services\Auth\TotpEnrollment;
use App\Services\Auth\WebSignIn;
use BaconQrCode\Renderer\Image\SvgImageBackEnd;
use BaconQrCode\Renderer\ImageRenderer;
use BaconQrCode\Renderer\RendererStyle\RendererStyle;
use BaconQrCode\Writer;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

class MfaSetupController extends Controller
{
    public const int MAX_ATTEMPTS = 5;

    public function __construct(
        protected TotpEnrollment $enrollment,
        protected WebSignIn $webSignIn,
    ) {}

    public function show(Request $request): Response|RedirectResponse
    {
        $user = $this->pendingUser($request);

        if ($user === null) {
            $this->forgetSetup($request);

            return redirect()->route('login');
        }

        if ($user->isDeactivated()) {
            return $this->refuseDeactivated($request, $user);
        }

        $enrollment = $request->session()->get('login.mfa_setup_begun') ? $this->enrollment->pending($user) : null;

        if ($enrollment === null) {
            $enrollment = $this->enrollment->begin($user);
            $request->session()->put('login.mfa_setup_begun', true);
        }

        return $this->render([
            'secret' => $enrollment['secret'],
            'qrCode' => $this->qrCodeDataUri($enrollment['qr_code_url']),
        ]);
    }

    public function store(Request $request): Response|RedirectResponse
    {
        MfaCodeVerifier::normalizeInput($request, 'code');

        $validated = $request->validate([
            'code' => ['required', 'string', 'size:6'],
        ]);

        $user = $this->pendingUser($request);

        if ($user === null) {
            $this->forgetSetup($request);

            return redirect()->route('login')->withErrors(['email' => 'Your sign-in has expired. Please sign in again.']);
        }

        if ($user->isDeactivated()) {
            return $this->refuseDeactivated($request, $user);
        }

        $recoveryCodes = $this->enrollment->confirm($user, $validated['code']);

        if ($recoveryCodes === null) {
            $attempts = (int) $request->session()->get('login.mfa_setup_attempts', 0) + 1;

            if ($attempts >= self::MAX_ATTEMPTS) {
                $this->forgetSetup($request);

                return redirect()->route('login')->withErrors(['email' => 'Too many invalid codes. Please sign in again.']);
            }

            $request->session()->put('login.mfa_setup_attempts', $attempts);

            return back()->withErrors(['code' => 'The verification code is invalid.']);
        }

        $remember = (bool) $request->session()->get('login.remember', false);
        $this->forgetSetup($request);

        $refusal = $this->webSignIn->signIn($request, $user, $remember, ['mfa_verified' => true, 'method' => 'totp']);

        if ($refusal !== null) {
            return redirect()->route('login')->withErrors(['email' => $refusal]);
        }

        return $this->render([
            'recoveryCodes' => $recoveryCodes,
            'continueUrl' => redirect()->intended('/')->getTargetUrl(),
        ]);
    }

    private function pendingUser(Request $request): ?User
    {
        if ((int) $request->session()->get('login.mfa_setup_expires_at', 0) < now()->timestamp) {
            return null;
        }

        $user = User::find($request->session()->get('login.mfa_setup_user_id'));

        if ($user === null || ! $user->mustSetUpMfa()) {
            return null;
        }

        $isCurrent = $user->session_version === (int) $request->session()->get('login.mfa_setup_session_version');

        return $isCurrent || $user->isDeactivated() ? $user : null;
    }

    private function refuseDeactivated(Request $request, User $user): RedirectResponse
    {
        $this->webSignIn->recordDeactivated($request, $user);
        $this->forgetSetup($request);

        return redirect()->route('login')->withErrors(['email' => WebSignIn::DEACTIVATED_MESSAGE]);
    }

    private function forgetSetup(Request $request): void
    {
        $request->session()->forget([
            'login.mfa_setup_user_id',
            'login.mfa_setup_session_version',
            'login.mfa_setup_begun',
            'login.mfa_setup_expires_at',
            'login.mfa_setup_attempts',
            'login.remember',
        ]);
    }

    /**
     * @param  array<string, mixed>  $data
     */
    private function render(array $data): Response
    {
        return response()->view('auth.mfa-setup', $data)->header('Cache-Control', 'no-store, private');
    }

    private function qrCodeDataUri(string $url): string
    {
        $svg = (new Writer(new ImageRenderer(new RendererStyle(192, 0), new SvgImageBackEnd)))->writeString($url);

        return 'data:image/svg+xml;base64,'.base64_encode($svg);
    }
}
