<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        DB::table('organizations')->select('id', 'settings')->whereNotNull('settings')->chunkById(500, function (Collection $organizations): void {
            foreach ($organizations as $organization) {
                $settings = json_decode($organization->settings, true);

                if (is_array($settings) && array_key_exists('allow_registration', $settings)) {
                    $settings['allow_registration'] = false;
                    DB::table('organizations')->where('id', $organization->id)->update(['settings' => json_encode($settings)]);
                }
            }
        });
    }

    public function down(): void {}
};
