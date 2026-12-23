@extends('reports._layout')

@section('title', 'User Activity Report')

@section('content')
<p class="meta">Period: <strong>{{ $report['date_range']['start'] }}</strong> to <strong>{{ $report['date_range']['end'] }}</strong></p>

<h2>Users</h2>
<table class="kv">
    <tr><td class="label">Members</td><td>{{ $report['user_statistics']['total_users'] }}</td></tr>
    <tr><td class="label">Signed in during the period</td><td>{{ $report['user_statistics']['active_users'] }}</td></tr>
    <tr><td class="label">New in the period</td><td>{{ $report['user_statistics']['new_users'] }}</td></tr>
    <tr><td class="label">With MFA</td><td>{{ $report['user_statistics']['mfa_enabled_users'] }} ({{ $report['user_statistics']['mfa_adoption_rate'] }}%)</td></tr>
</table>

<h2>Sign-ins</h2>
<table class="kv">
    <tr><td class="label">Successful</td><td>{{ $report['login_statistics']['total_logins'] }}</td></tr>
    <tr><td class="label">Failed</td><td>{{ $report['login_statistics']['failed_logins'] }}</td></tr>
    <tr><td class="label">Success rate</td><td>{{ $report['login_statistics']['success_rate'] }}%</td></tr>
</table>

<h2>Sign-ins per day</h2>
<table>
    <tr><th>Date</th><th>Sign-ins</th><th>Users</th></tr>
    @forelse ($report['daily_activity'] as $day)
        <tr><td>{{ $day->date }}</td><td>{{ $day->count }}</td><td>{{ $day->unique_users }}</td></tr>
    @empty
        <tr><td colspan="3" class="text-muted">No sign-ins in the period</td></tr>
    @endforelse
</table>

<h2>Most active application users</h2>
<table>
    <tr><th>Name</th><th>Email</th><th>Application sign-ins (all time)</th><th>Last sign-in</th><th>MFA</th></tr>
    @forelse ($report['top_users'] as $user)
        <tr><td>{{ $user['name'] }}</td><td>{{ $user['email'] }}</td><td>{{ $user['total_logins'] }}</td><td>{{ $user['last_login_at'] }}</td><td>{{ $user['mfa_enabled'] ? 'Yes' : 'No' }}</td></tr>
    @empty
        <tr><td colspan="5" class="text-muted">Nobody signed in to an application</td></tr>
    @endforelse
</table>

<h2>Roles</h2>
<table>
    <tr><th>Role</th><th>Members</th></tr>
    @foreach ([...$report['role_distribution'], ...$report['custom_role_distribution']] as $role)
        <tr><td>{{ $role['role'] }}</td><td>{{ $role['count'] }}</td></tr>
    @endforeach
</table>
@endsection
