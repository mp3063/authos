@extends('layouts.auth')

@section('title', 'Sign in')

@section('content')
    <h1 class="text-center text-2xl font-bold">Sign in</h1>

    <form method="post" action="{{ route('login.store') }}" class="mt-6 space-y-4">
        @csrf

        @if (session('status'))
            <p class="rounded-md bg-green-50 px-3 py-2 text-sm text-green-700" role="status">{{ session('status') }}</p>
        @endif

        @error('email')
            <p class="rounded-md bg-red-50 px-3 py-2 text-sm text-red-700" role="alert">{{ $message }}</p>
        @enderror

        <div>
            <label for="email" class="block text-sm font-medium text-gray-700">Email</label>
            <input id="email" type="email" name="email" value="{{ old('email') }}" required autofocus autocomplete="username"
                class="mt-1 block w-full rounded-md border border-gray-300 px-3 py-2 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500">
        </div>

        <div>
            <label for="password" class="block text-sm font-medium text-gray-700">Password</label>
            <input id="password" type="password" name="password" required autocomplete="current-password"
                class="mt-1 block w-full rounded-md border border-gray-300 px-3 py-2 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500">
            @error('password')
                <p class="mt-1 text-sm text-red-700">{{ $message }}</p>
            @enderror
        </div>

        <label class="flex items-center gap-2 text-sm text-gray-700">
            <input type="checkbox" name="remember" value="1" @checked(old('remember')) class="rounded border-gray-300">
            Remember me
        </label>

        <button type="submit" class="w-full rounded-md bg-[var(--brand-primary,#4f46e5)] px-4 py-2 text-sm font-medium text-white hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:ring-offset-2">
            Sign in
        </button>
    </form>

    @if ($socialProviders !== [])
        <div class="mt-6 space-y-3">
            <p class="text-center text-sm text-gray-500">Or continue with</p>
            @foreach ($socialProviders as $provider)
                <a href="{{ $provider['url'] }}"
                    class="block w-full rounded-md border border-gray-300 px-4 py-2 text-center text-sm font-medium text-gray-700 hover:bg-gray-50 focus:outline-none focus:ring-2 focus:ring-indigo-500">
                    Continue with {{ $provider['name'] }}
                </a>
            @endforeach
        </div>
    @endif
@endsection
