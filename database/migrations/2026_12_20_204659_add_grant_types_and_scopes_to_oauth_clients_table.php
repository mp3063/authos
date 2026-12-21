<?php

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
                $settings = json_decode((string) $application->settings, true);

                DB::table('oauth_clients')->where('id', $application->passport_client_id)->update([
                    'grant_types' => json_encode($this->grantTypes(
                        json_decode((string) $application->allowed_grant_types, true) ?: [],
                        ($settings['client_type'] ?? null) === 'public',
                    )),
                    'scopes' => is_array($scopes) && $scopes !== [] ? json_encode($scopes) : null,
                ]);
            });
    }

    public function down(): void
    {
        Schema::table('oauth_clients', function (Blueprint $table) {
            $table->dropColumn(['grant_types', 'scopes']);
            $table->boolean('personal_access_client')->change();
            $table->boolean('password_client')->change();
        });
    }

    /**
     * @param  array<int, string>  $allowed
     * @return array<int, string>
     */
    private function grantTypes(array $allowed, bool $isPublicClient): array
    {
        $supported = $isPublicClient ? ['authorization_code', 'refresh_token'] : ['authorization_code', 'client_credentials', 'password', 'refresh_token'];
        $grantTypes = array_values(array_intersect($allowed, $supported));

        if ($grantTypes === []) {
            return ['authorization_code', 'refresh_token'];
        }

        if (array_intersect($grantTypes, ['authorization_code', 'password']) !== []) {
            $grantTypes[] = 'refresh_token';
        }

        return array_values(array_unique($grantTypes));
    }
};
