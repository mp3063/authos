<?php

use App\Services\OAuth\ApplicationClientSync;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('oauth_clients', function (Blueprint $table) {
            $table->json('grant_types')->nullable();
            $table->json('scopes')->nullable();
            $table->boolean('personal_access_client')->default(false)->change();
            $table->boolean('password_client')->default(false)->change();
        });

        DB::table('applications')
            ->whereNotNull('passport_client_id')
            ->orderBy('id')
            ->each(function (object $application) {
                $scopes = json_decode((string) $application->scopes, true);

                DB::table('oauth_clients')->where('id', $application->passport_client_id)->update([
                    'grant_types' => json_encode(ApplicationClientSync::clientGrantTypes(json_decode((string) $application->allowed_grant_types, true) ?: [], (json_decode((string) $application->settings, true)['client_type'] ?? null) === 'public')),
                    'scopes' => ApplicationClientSync::clientScopes(is_array($scopes) ? $scopes : null) === null ? null : json_encode($scopes),
                ]);
            });
    }

    public function down(): void
    {
        Schema::table('oauth_clients', function (Blueprint $table) {
            $table->dropColumn(['grant_types', 'scopes']);
        });
    }
};
