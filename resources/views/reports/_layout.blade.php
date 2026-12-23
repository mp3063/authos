<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>@yield('title') — {{ $report['organization']['name'] }}</title>
    @include('compliance._styles')
</head>
<body>
<div class="header-band">
    <span class="org-name">{{ $report['organization']['name'] }}</span><br>
    <span class="report-type">@yield('title')</span>
</div>
<div class="footer">
    {{ $report['organization']['name'] }} &middot; Generated {{ \Carbon\Carbon::parse($report['generated_at'])->format('Y-m-d H:i T') }}
</div>
@yield('content')
</body>
</html>
