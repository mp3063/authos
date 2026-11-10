@extends('layouts.auth')

@section('title', 'Sign out')

@section('content')
    <h1 class="text-center text-2xl font-bold">Sign out?</h1>
    <p class="mt-4 text-center text-sm text-gray-600">An application asked to sign you out of your account.</p>

    <form method="post" action="{{ route('oidc.logout.confirm') }}" class="mt-6">
        @csrf
        @if ($clientId !== null)
            <input type="hidden" name="client_id" value="{{ $clientId }}">
        @endif
        @if ($postLogoutRedirectUri !== null)
            <input type="hidden" name="post_logout_redirect_uri" value="{{ $postLogoutRedirectUri }}">
        @endif
        @if ($state !== null)
            <input type="hidden" name="state" value="{{ $state }}">
        @endif

        <button type="submit" class="w-full rounded-md bg-[var(--brand-primary,#4f46e5)] px-4 py-2 text-sm font-medium text-white hover:opacity-90 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:ring-offset-2">
            Sign out
        </button>
    </form>
@endsection
