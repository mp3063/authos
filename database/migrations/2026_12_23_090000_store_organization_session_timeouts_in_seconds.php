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
                $timeout = filter_var($settings['session_timeout'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 5, 'max_range' => 299]]);

                if ($timeout !== false) {
                    $settings['session_timeout'] = $timeout * 60;
                    DB::table('organizations')->where('id', $organization->id)->update(['settings' => json_encode($settings)]);
                }
            }
        });
    }

    public function down(): void {}
};
