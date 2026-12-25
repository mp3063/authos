@extends('layouts.auth')

@section('title', 'Confirm your email')

@section('content')
    <h1 class="text-center text-2xl font-bold">Confirm your email</h1>
    <p class="mt-2 text-center text-sm text-gray-600">Enter the password you chose at sign-up to confirm {{ $email }}.</p>

    <form method="post" action="{{ $action }}" class="mt-6 space-y-4">
        @csrf

        <div>
            <label for="password" class="block text-sm font-medium text-gray-700">Password</label>
            <input id="password" type="password" name="password" required autofocus autocomplete="current-password"
                class="mt-1 block w-full rounded-md border border-gray-300 px-3 py-2 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500">
            @error('password')
                <p class="mt-1 text-sm text-red-700" role="alert">{{ $message }}</p>
            @enderror
        </div>

        <button type="submit" class="w-full rounded-md bg-[var(--brand-primary,#4f46e5)] px-4 py-2 text-sm font-medium text-white hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:ring-offset-2">
            Confirm
        </button>
    </form>

    <p class="mt-6 text-center text-sm text-gray-600">You did not create this account? Close this page. The email address stays unconfirmed, and nobody can sign in with it.</p>
@endsection
