<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        DB::table('applications')
            ->whereNotNull('passport_client_id')
            ->whereIn('organization_id', DB::table('organizations')->where('is_active', false)->select('id'))
            ->select(['id', 'passport_client_id'])
            ->chunkById(500, function (Collection $applications) {
                $clientIds = $applications->pluck('passport_client_id')->all();

                DB::table('oauth_clients')->whereIn('id', $clientIds)->update(['revoked' => true]);
                DB::table('oauth_access_tokens')->whereNull('user_id')->whereIn('client_id', $clientIds)->update(['revoked' => true]);
            });
    }

    public function down(): void {}
};
