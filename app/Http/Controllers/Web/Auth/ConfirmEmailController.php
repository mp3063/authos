<?php

namespace App\Http\Controllers\Web\Auth;

use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\Auth\EmailConfirmation;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\View\View;

class ConfirmEmailController extends Controller
{
    public function __construct(private readonly EmailConfirmation $confirmation) {}

    public function show(Request $request, int $user, string $hash): View|RedirectResponse
    {
        $member = $this->memberOfLink($request, $user, $hash);

        return match (true) {
            $member === null => $this->refuseLink(),
            ! $member->must_confirm_email => $this->leadToSignIn(),
            default => view('auth.confirm-email', ['email' => $member->email, 'action' => $request->fullUrl()]),
        };
    }

    public function store(Request $request, int $user, string $hash): RedirectResponse
    {
        $member = $this->memberOfLink($request, $user, $hash);

        if ($member === null) {
            return $this->refuseLink();
        }

        if (! $member->must_confirm_email) {
            return $this->leadToSignIn();
        }

        $request->validate(['password' => ['required', 'string']]);

        if (! Hash::check($request->string('password')->value(), $member->password)) {
            return redirect()->to($request->fullUrl())->withErrors(['password' => 'The password is not correct.']);
        }

        return $this->confirmation->confirm($member) ? $this->leadToSignIn() : $this->refuseLink();
    }

    private function memberOfLink(Request $request, int $user, string $hash): ?User
    {
        $member = $request->hasValidRelativeSignature() ? User::find($user) : null;

        return $member !== null && hash_equals(EmailConfirmation::hash($member), $hash) ? $member : null;
    }

    private function leadToSignIn(): RedirectResponse
    {
        return redirect()->route('login')->with('status', EmailConfirmation::CONFIRMED_MESSAGE);
    }

    private function refuseLink(): RedirectResponse
    {
        return redirect()->route('login')->withErrors(['email' => EmailConfirmation::INVALID_LINK_MESSAGE]);
    }
}
