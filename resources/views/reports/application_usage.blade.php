@extends('reports._layout')

@section('title', 'Application Usage Report')

@section('content')
<h2>Summary</h2>
<table class="kv">
    <tr><td class="label">Applications</td><td>{{ $report['summary']['total_applications'] }}</td></tr>
    <tr><td class="label">Active applications</td><td>{{ $report['summary']['active_applications'] }}</td></tr>
    <tr><td class="label">Users across applications</td><td>{{ $report['summary']['total_users_across_apps'] }}</td></tr>
    <tr><td class="label">Sign-ins across applications</td><td>{{ $report['summary']['total_logins_across_apps'] }}</td></tr>
</table>

<h2>Applications</h2>
<table>
    <tr><th>Name</th><th>Users</th><th>Active (30 days)</th><th>Sign-ins</th><th>Last sign-in</th><th>Status</th></tr>
    @forelse ($report['applications'] as $application)
        <tr><td>{{ $application['name'] }}</td><td>{{ $application['total_users'] }}</td><td>{{ $application['active_users'] }}</td><td>{{ $application['total_logins'] }}</td><td>{{ $application['last_activity'] ?? 'Never' }}</td><td>{{ $application['is_active'] ? 'Active' : 'Inactive' }}</td></tr>
    @empty
        <tr><td colspan="6" class="text-muted">No applications</td></tr>
    @endforelse
</table>

<h2>Tokens</h2>
<table>
    <tr><th>Application</th><th>Issued</th><th>Not revoked</th><th>Revoked</th></tr>
    @forelse ($report['token_statistics'] as $tokens)
        <tr><td>{{ $tokens->application_name }}</td><td>{{ $tokens->total_tokens }}</td><td>{{ $tokens->active_tokens }}</td><td>{{ $tokens->revoked_tokens }}</td></tr>
    @empty
        <tr><td colspan="4" class="text-muted">No tokens issued</td></tr>
    @endforelse
</table>
@endsection
