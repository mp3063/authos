<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    private const TOKEN_KEYS = ['access_token', 'refresh_token', 'id_token'];

    public function up(): void
    {
        DB::table('sso_sessions')
            ->whereNotNull('metadata')
            ->select(['id', 'metadata'])
            ->eachById(function (object $session) {
                $metadata = json_decode((string) $session->metadata, true);

                if (! is_array($metadata) || ! Arr::hasAny($metadata, self::TOKEN_KEYS)) {
                    return;
                }

                $tokens = array_filter(Arr::only($metadata, self::TOKEN_KEYS), fn (mixed $token) => is_string($token) && $token !== '');
                $metadata = Arr::except($metadata, self::TOKEN_KEYS);

                if ($tokens !== []) {
                    $metadata['upstream_tokens'] = Crypt::encryptString(json_encode($tokens, JSON_THROW_ON_ERROR));
                }

                DB::table('sso_sessions')->where('id', $session->id)->update(['metadata' => json_encode($metadata, JSON_THROW_ON_ERROR)]);
            });
    }

    public function down(): void {}
};
