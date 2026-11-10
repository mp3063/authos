<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>@yield('title') - {{ config('app.name') }}</title>
    @vite('resources/css/app.css')
    @if ($brandColor || $brandCss)
        <style nonce="{{ request()->attributes->get('csp_nonce') }}">
            @if ($brandColor):root { --brand-primary: {{ $brandColor }}; }@endif

            {!! $brandCss !!}
        </style>
    @endif
</head>
<body class="min-h-screen bg-gray-100 text-gray-900 antialiased">
    <main class="flex min-h-screen items-center justify-center px-4 py-12">
        <div class="w-full max-w-md rounded-lg bg-white p-6 shadow-md">
            @if ($branding?->logo_url)
                <img src="{{ $branding->logo_url }}" alt="{{ $brandName }}" class="mx-auto mb-4 h-12">
            @endif
            @if ($brandName)
                <p class="mb-4 text-center text-sm text-gray-600">{{ $brandName }}</p>
            @endif
            @yield('content')
        </div>
    </main>
</body>
</html>
