@extends('reports._layout')

@section('title', 'Security Audit Report')

@section('content')
<p class="meta">Period: <strong>{{ $report['audit_period']['start'] }}</strong> to <strong>{{ $report['audit_period']['end'] }}</strong></p>

<h2>Summary</h2>
<table class="kv">
    <tr><td class="label">Security incidents</td><td>{{ $report['security_incidents']['total'] }} ({{ $report['security_incidents']['critical'] }} critical, {{ $report['security_incidents']['resolved'] }} resolved)</td></tr>
    <tr><td class="label">Failed sign-ins</td><td>{{ $report['security_summary']['total_failed_logins'] }}</td></tr>
    <tr><td class="label">Blocked addresses among them</td><td>{{ $report['security_summary']['blocked_ips'] }}</td></tr>
    <tr><td class="label">Locked accounts</td><td>{{ $report['security_summary']['locked_accounts'] }}</td></tr>
    <tr><td class="label">Members without MFA</td><td>{{ $report['security_summary']['users_without_mfa'] }}</td></tr>
    <tr><td class="label">Password changes</td><td>{{ $report['security_summary']['password_changes'] }}</td></tr>
    <tr><td class="label">Compliance score</td><td>{{ $report['security_summary']['compliance_score'] }}%</td></tr>
</table>

<h2>Recommendations</h2>
<table>
    <tr><th>Priority</th><th>Recommendation</th><th>Action</th></tr>
    @forelse ($report['recommendations'] as $recommendation)
        <tr><td>{{ ucfirst($recommendation['priority']) }}</td><td>{{ $recommendation['description'] }}</td><td>{{ $recommendation['action'] }}</td></tr>
    @empty
        <tr><td colspan="3" class="text-muted">None</td></tr>
    @endforelse
</table>

<h2>Addresses with ten or more failed sign-ins</h2>
<table>
    <tr><th>Address</th><th>Failed sign-ins</th><th>Users</th><th>Last</th></tr>
    @forelse ($report['suspicious_ip_addresses']->take(100) as $address)
        <tr><td>{{ $address->ip_address }}</td><td>{{ $address->failed_attempts }}</td><td>{{ $address->affected_users }}</td><td>{{ $address->last_attempt }}</td></tr>
    @empty
        <tr><td colspan="4" class="text-muted">None</td></tr>
    @endforelse
</table>
@if ($report['suspicious_ip_addresses']->count() > 100)
    <p class="meta">{{ $report['suspicious_ip_addresses']->count() - 100 }} more are not listed.</p>
@endif

<h2>Privileged users</h2>
<table>
    <tr><th>Name</th><th>Email</th><th>Roles</th><th>MFA</th></tr>
    @foreach ($report['privileged_users'] as $user)
        <tr><td>{{ $user['name'] }}</td><td>{{ $user['email'] }}</td><td>{{ $user['roles']->implode(', ') }}</td><td>{{ $user['mfa_enabled'] ? 'Yes' : 'No' }}</td></tr>
    @endforeach
</table>

<h2>Members without MFA</h2>
<table>
    <tr><th>Name</th><th>Email</th></tr>
    @foreach ($report['users_without_mfa']->take(100) as $user)
        <tr><td>{{ $user['name'] }}</td><td>{{ $user['email'] }}</td></tr>
    @endforeach
</table>
@if ($report['users_without_mfa']->count() > 100)
    <p class="meta">{{ $report['users_without_mfa']->count() - 100 }} more are not listed.</p>
@endif

<h2>Security events of the last 30 days</h2>
<table>
    <tr><th>Time</th><th>Event</th><th>User</th><th>Address</th></tr>
    @forelse ($report['recent_security_events'] as $event)
        <tr><td>{{ $event['created_at'] }}</td><td>{{ $event['event'] }}</td><td>{{ $event['user']['email'] ?? '' }}</td><td>{{ $event['ip_address'] }}</td></tr>
    @empty
        <tr><td colspan="4" class="text-muted">None</td></tr>
    @endforelse
</table>
@endsection
