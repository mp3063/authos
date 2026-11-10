<?php

namespace App\Http\Controllers\Web\Auth;

use App\Http\Controllers\Controller;
use App\Models\User;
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
        $validated = $request->validate([
            'code' => ['required', 'string', 'size:6'],
        ]);

        $user = $this->pendingUser($request);

        if ($user === null) {
            $this->forgetSetup($request);

            return redirect()->route('login')->withErrors(['email' => 'Your sign-in has expired. Please sign in again.']);
        }

        $recoveryCodes = $this->enrollment->confirm($user, $validated['code']);

        if ($recoveryCodes === null) {
            return back()->withErrors(['code' => 'The verification code is invalid.']);
        }

        $remember = (bool) $request->session()->get('login.remember', false);
        $this->forgetSetup($request);

        if (! $this->webSignIn->signIn($request, $user, $remember)) {
            return redirect()->route('login')->withErrors(['email' => WebSignIn::DEACTIVATED_MESSAGE]);
        }

        return $this->render([
            'recoveryCodes' => $recoveryCodes,
            'continueUrl' => redirect()->intended('/')->getTargetUrl(),
        ]);
    }

    private function pendingUser(Request $request): ?User
    {
        $user = User::find($request->session()->get('login.mfa_setup_user_id'));

        return $user?->mustSetUpMfa() ? $user : null;
    }

    private function forgetSetup(Request $request): void
    {
        $request->session()->forget(['login.mfa_setup_user_id', 'login.mfa_setup_begun', 'login.remember']);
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
