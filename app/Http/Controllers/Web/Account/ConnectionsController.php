<?php

namespace App\Http\Controllers\Web\Account;

use App\Http\Controllers\Controller;
use App\Models\SocialAccount;
use App\Models\User;
use App\Services\Auth\SocialAccountUnlinker;
use App\Services\SocialAuthService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\View\View;

class ConnectionsController extends Controller
{
    public function __construct(
        private SocialAuthService $socialAuthService,
        private SocialAccountUnlinker $unlinker,
    ) {}

    public function index(Request $request): View
    {
        /** @var User $user */
        $user = $request->user();
        $connected = $this->connectedProviders($user);

        $providers = collect($this->socialAuthService->getAvailableProviders())
            ->filter(fn (array $provider, string $key): bool => $provider['enabled'] || in_array($key, $connected, true))
            ->map(fn (array $provider, string $key): array => ['key' => $key, 'name' => $provider['name'], 'connected' => in_array($key, $connected, true)])
            ->values()
            ->all();

        return view('account.connections', ['providers' => $providers]);
    }

    public function connect(Request $request, string $provider): RedirectResponse
    {
        if (! $this->socialAuthService->isProviderSupported($provider) || ! $this->socialAuthService->isProviderEnabled($provider)) {
            return $this->back(error: 'This provider is not available.');
        }

        try {
            return redirect($this->socialAuthService->getRedirectUrl($provider, null, null, $request->user()->id));
        } catch (\Exception $e) {
            Log::error('Social account link redirect failed', ['provider' => $provider, 'error' => $e->getMessage()]);

            return $this->back(error: 'Could not reach '.$this->name($provider).'. Try again.');
        }
    }

    public function disconnect(Request $request, string $provider): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();

        if (! $user->hasPassword()) {
            return $this->back(error: 'Set a password before disconnecting a sign-in method.');
        }

        if (! $this->unlinker->unlink($user, $provider)) {
            return $this->back(error: $this->name($provider).' is not connected.');
        }

        return $this->back(status: $this->name($provider).' is no longer connected.');
    }

    private function name(string $provider): string
    {
        return $this->socialAuthService->getAvailableProviders()[$provider]['name'] ?? ucfirst($provider);
    }

    private function back(?string $status = null, ?string $error = null): RedirectResponse
    {
        $redirect = redirect()->route('account.connections');

        return $error !== null ? $redirect->withErrors(['provider' => $error]) : $redirect->with('status', $status);
    }

    /**
     * @return array<int, string>
     */
    private function connectedProviders(User $user): array
    {
        return SocialAccount::query()->where('user_id', $user->id)->pluck('provider')
            ->push($user->provider)
            ->filter()
            ->unique()
            ->values()
            ->all();
    }
}
