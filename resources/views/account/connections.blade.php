@extends('layouts.auth')

@section('title', 'Connected accounts')

@section('content')
    <h1 class="text-center text-2xl font-bold">Connected accounts</h1>
    <p class="mt-2 text-center text-sm text-gray-600">Connect an account to sign in with it instead of your password.</p>

    @if (session('status'))
        <p class="mt-4 rounded-md bg-green-50 px-3 py-2 text-sm text-green-700" role="status">{{ session('status') }}</p>
    @endif

    @error('provider')
        <p class="mt-4 rounded-md bg-red-50 px-3 py-2 text-sm text-red-700" role="alert">{{ $message }}</p>
    @enderror

    <ul class="mt-6 divide-y divide-gray-200">
        @forelse ($providers as $provider)
            <li class="flex items-center justify-between py-3">
                <span class="text-sm font-medium">{{ $provider['name'] }}</span>
                <form method="post" action="{{ route('account.connections.'.($provider['connected'] ? 'disconnect' : 'connect'), $provider['key']) }}">
                    @csrf
                    @if ($provider['connected'])
                        @method('DELETE')
                        <button type="submit" class="rounded-md border border-gray-300 px-3 py-1 text-sm text-gray-700 hover:bg-gray-50">Disconnect</button>
                    @else
                        <button type="submit" class="rounded-md bg-[var(--brand-primary,#4f46e5)] px-3 py-1 text-sm text-white hover:opacity-90">Connect</button>
                    @endif
                </form>
            </li>
        @empty
            <li class="py-3 text-sm text-gray-600">No sign-in providers are available.</li>
        @endforelse
    </ul>
@endsection
