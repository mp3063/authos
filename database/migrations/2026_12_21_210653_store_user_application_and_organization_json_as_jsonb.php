<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    private const array JSON_COLUMNS = [
        'users' => ['profile', 'metadata', 'provider_data', 'mfa_methods'],
        'applications' => ['redirect_uris', 'allowed_origins', 'allowed_grant_types', 'settings', 'scopes', 'post_logout_redirect_uris'],
        'organizations' => ['settings'],
    ];

    public function up(): void
    {
        Schema::table('users', function (Blueprint $table) {
            $table->text('two_factor_secret')->nullable()->change();
        });

        $this->convertJsonColumns('jsonb');
    }

    public function down(): void
    {
        $this->convertJsonColumns('json');
    }

    private function convertJsonColumns(string $type): void
    {
        if (DB::getDriverName() !== 'pgsql') {
            return;
        }

        foreach (self::JSON_COLUMNS as $table => $columns) {
            // jsonb refuses the escaped null character that json accepts
            $changes = array_map(fn (string $column): string => "alter column {$column} type {$type} using "
                ."regexp_replace({$column}::text, '(?<!\\\\)((?:\\\\\\\\)*)\\\\u0000', '\\1', 'g')::{$type}", $columns);

            DB::statement("alter table {$table} ".implode(', ', $changes));
        }
    }
};
