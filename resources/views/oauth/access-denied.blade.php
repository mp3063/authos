@extends('layouts.auth')

@section('title', 'Access denied')

@section('content')
    <h1 class="text-center text-2xl font-bold">Access denied</h1>
    <p class="mt-4 text-sm text-gray-600">Your account does not have access to <strong>{{ $application->name }}</strong>.</p>
    <p class="mt-2 text-sm text-gray-600">Ask an administrator of your organization to grant you access.</p>
@endsection
