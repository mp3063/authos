<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        DB::table('security_incidents')
            ->whereNull('organization_id')
            ->whereNotNull('user_id')
            ->update(['organization_id' => DB::raw('(select users.organization_id from users where users.id = security_incidents.user_id)')]);
    }

    public function down(): void {}
};
