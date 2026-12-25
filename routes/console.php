<?php

use App\Models\SSOSession;
use Illuminate\Foundation\Inspiring;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Schedule;

Artisan::command('inspire', function () {
    $this->comment(Inspiring::quote());
})->purpose('Display an inspiring quote');

Schedule::command('invitations:cleanup-expired')
    ->daily()
    ->withoutOverlapping()
    ->onOneServer()
    ->runInBackground();

Schedule::command('compliance:dispatch-scheduled')
    ->everyMinute()
    ->withoutOverlapping()
    ->onOneServer();

Schedule::command('compliance:enforce-retention')
    ->dailyAt('03:00')
    ->onOneServer();

Schedule::command('compliance:cleanup-expired-reports')
    ->dailyAt('03:30')
    ->onOneServer();

Schedule::command('bulk-jobs:purge-files')
    ->dailyAt('04:00')
    ->onOneServer();

Schedule::command('audit-exports:purge-files')
    ->dailyAt('04:10')
    ->onOneServer();

Schedule::command('exports:purge-orphans')
    ->dailyAt('04:20');

Schedule::command('users:purge-unconfirmed')
    ->dailyAt('04:30')
    ->onOneServer();

Schedule::command('model:prune', ['--model' => [SSOSession::class]])
    ->daily()
    ->onOneServer();
