<?php

namespace App\Http\Controllers\Web\Account;

use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\Auth\LoginFailureRecorder;
use App\Services\Auth\LoginGate;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\View\View;

class ConfirmPasswordController extends Controller
{
    public function __construct(private LoginFailureRecorder $failures, private LoginGate $gate) {}

    public function show(): View
    {
        return view('auth.confirm-password');
    }

    public function store(Request $request): RedirectResponse
    {
        $validated = $request->validate(['password' => ['required', 'string']]);

        /** @var User $user */
        $user = $request->user();
        $blockedResponse = $this->gate->blockedResponse($request, $user->email, null);

        if ($blockedResponse !== null) {
            return back()->withErrors(['password' => LoginGate::blockedMessage($blockedResponse)]);
        }

        if (! $user->hasPassword() || ! Hash::check($validated['password'], $user->password)) {
            $this->failures->record($request, $user->email, $user, null, 'invalid_credentials', 'password_confirmation_failed');

            return back()->withErrors(['password' => 'The password is incorrect.']);
        }

        $request->session()->passwordConfirmed();

        return redirect()->intended(route('account.connections'));
    }
}
