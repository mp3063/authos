<?php

namespace App\Http\Controllers\Web;

use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\Auth\SignUpOffer;
use App\Services\Auth\SignUpRefused;
use App\Services\InvitationService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

class AcceptInvitationController extends Controller
{
    public function __invoke(Request $request, InvitationService $invitations, string $token): RedirectResponse
    {
        $offer = SignUpOffer::fromInvitation($token);
        $user = $request->user('web');

        if ($offer?->invitation !== null && $user instanceof User) {
            return $this->accept($invitations, $offer, $user);
        }

        $account = $offer?->invitedAccount();

        if ($offer !== null && $account !== null && $offer->isFor($account)) {
            return redirect()->guest(route('login'));
        }

        return redirect()->route('filament.admin.auth.register', ['invitation' => $token]);
    }

    private function accept(InvitationService $invitations, SignUpOffer $offer, User $user): RedirectResponse
    {
        try {
            $invitations->acceptInvitationAsExistingUser($offer->invitation->token, $user);
        } catch (SignUpRefused $refusal) {
            return redirect()->route('account.connections')->withErrors(['provider' => $refusal->getMessage()]);
        }

        return redirect()->route('account.connections')
            ->with('status', "You have joined {$offer->organization->name} as {$offer->invitation->role}.");
    }
}
