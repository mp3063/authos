<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        DB::table('sso_configurations')
            ->whereIn('provider', ['saml', 'saml2'])
            ->orderBy('id')
            ->each(function (object $configuration) {
                $settings = json_decode((string) $configuration->settings, true) ?: [];

                if (array_key_exists('allow_idp_initiated', $settings)) {
                    return;
                }

                DB::table('sso_configurations')
                    ->where('id', $configuration->id)
                    ->update(['settings' => json_encode([...$settings, 'allow_idp_initiated' => true])]);
            });
    }

    public function down(): void {}
};
