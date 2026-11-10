@extends('layouts.auth')

@section('title', 'Verify your identity')

@section('content')
    <h1 class="text-center text-2xl font-bold">Verify your identity</h1>
    <p class="mt-2 text-center text-sm text-gray-600">Enter the code from your authenticator app, or one of your recovery codes.</p>

    <form method="post" action="{{ route('login.mfa.store') }}" class="mt-6 space-y-4">
        @csrf

        <div>
            <label for="code" class="block text-sm font-medium text-gray-700">Verification code</label>
            <input id="code" type="text" name="code" required autofocus autocomplete="one-time-code"
                class="mt-1 block w-full rounded-md border border-gray-300 px-3 py-2 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500">
            @error('code')
                <p class="mt-1 text-sm text-red-700" role="alert">{{ $message }}</p>
            @enderror
        </div>

        <button type="submit" class="w-full rounded-md bg-[var(--brand-primary,#4f46e5)] px-4 py-2 text-sm font-medium text-white hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:ring-offset-2">
            Verify
        </button>
    </form>

    <p class="mt-6 text-center text-sm">
        <a href="{{ route('login') }}" class="text-[var(--brand-primary,#4f46e5)] hover:opacity-80">Back to sign in</a>
    </p>
@endsection
