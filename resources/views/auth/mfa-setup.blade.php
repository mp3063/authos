@extends('layouts.auth')

@section('title', 'Set up two-factor authentication')

@section('content')
    @isset($recoveryCodes)
        <h1 class="text-center text-2xl font-bold">Save your recovery codes</h1>
        <p class="mt-2 text-center text-sm text-gray-600">Each code signs you in once if you lose your authenticator. Store them somewhere safe: they will not be shown again.</p>

        <ul class="mt-6 grid grid-cols-2 gap-2 rounded-md bg-gray-50 p-4 font-mono text-sm">
            @foreach ($recoveryCodes as $recoveryCode)
                <li>{{ $recoveryCode }}</li>
            @endforeach
        </ul>

        <a href="{{ $continueUrl }}" class="mt-6 block w-full rounded-md bg-[var(--brand-primary,#4f46e5)] px-4 py-2 text-center text-sm font-medium text-white hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:ring-offset-2">
            Continue
        </a>
    @else
        <h1 class="text-center text-2xl font-bold">Set up two-factor authentication</h1>
        <p class="mt-2 text-center text-sm text-gray-600">Your organization requires two-factor authentication. Scan the QR code with your authenticator app, then enter the code it shows.</p>

        <img src="{{ $qrCode }}" alt="QR code for your authenticator app" width="192" height="192" class="mx-auto mt-6">

        <p class="mt-4 text-center text-sm text-gray-600">Can't scan it? Enter this key instead:</p>
        <p class="mt-1 break-all text-center font-mono text-sm">{{ $secret }}</p>

        <form method="post" action="{{ route('mfa.setup.store') }}" class="mt-6 space-y-4">
            @csrf

            <div>
                <label for="code" class="block text-sm font-medium text-gray-700">Verification code</label>
                <input id="code" type="text" name="code" required autofocus inputmode="numeric" autocomplete="one-time-code"
                    class="mt-1 block w-full rounded-md border border-gray-300 px-3 py-2 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500">
                @error('code')
                    <p class="mt-1 text-sm text-red-700" role="alert">{{ $message }}</p>
                @enderror
            </div>

            <button type="submit" class="w-full rounded-md bg-[var(--brand-primary,#4f46e5)] px-4 py-2 text-sm font-medium text-white hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:ring-offset-2">
                Verify and continue
            </button>
        </form>

        <p class="mt-6 text-center text-sm">
            <a href="{{ route('login') }}" class="text-[var(--brand-primary,#4f46e5)] hover:opacity-80">Back to sign in</a>
        </p>
    @endisset
@endsection
