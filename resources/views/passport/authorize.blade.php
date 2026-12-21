@extends('layouts.auth')

@section('title', 'Authorization Request')

@section('content')
    <div class="text-center">
        <h1 class="text-3xl font-extrabold">Authorization Request</h1>
        <p class="mt-2 text-sm text-gray-600">
            <strong>{{ $client->name }}</strong> is requesting permission to access your account
        </p>
    </div>

    <div class="mt-8">
        <div class="rounded-md bg-gray-50 px-4 py-3">
            <h2 class="text-sm font-medium">This application will be able to:</h2>
            <ul class="mt-2 space-y-1 text-sm text-gray-600">
                @if (count($scopes) > 0)
                    @foreach ($scopes as $scope)
                        <li>• {{ $scope->description }}</li>
                    @endforeach
                @else
                    <li>• Access your basic profile information</li>
                @endif
            </ul>
        </div>

        <div class="mt-6 flex flex-col space-y-4">
            <form method="post" action="{{ route('passport.authorizations.approve') }}">
                @csrf
                <input type="hidden" name="state" value="{{ $request->state }}">
                <input type="hidden" name="client_id" value="{{ $client->id }}">
                <input type="hidden" name="auth_token" value="{{ $authToken }}">

                <button type="submit" class="flex w-full justify-center rounded-md border border-transparent bg-[var(--brand-primary,#4f46e5)] px-4 py-2 text-sm font-medium text-white shadow-sm hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:ring-offset-2">
                    Authorize
                </button>
            </form>

            <form method="post" action="{{ route('passport.authorizations.deny') }}">
                @csrf
                @method('DELETE')
                <input type="hidden" name="state" value="{{ $request->state }}">
                <input type="hidden" name="client_id" value="{{ $client->id }}">
                <input type="hidden" name="auth_token" value="{{ $authToken }}">

                <button type="submit" class="flex w-full justify-center rounded-md border border-gray-300 bg-white px-4 py-2 text-sm font-medium text-gray-700 shadow-sm hover:bg-gray-50 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:ring-offset-2">
                    Cancel
                </button>
            </form>
        </div>

        <div class="mt-6 text-center">
            <p class="text-xs text-gray-500">
                You are logged in as <strong>{{ $user->name }}</strong> ({{ $user->email }})
            </p>
        </div>
    </div>
@endsection
