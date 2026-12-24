<?php

use App\Services\CacheInvalidationService;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Spatie\Permission\PermissionRegistrar;

return new class extends Migration
{
    public function up(): void
    {
        $roles = DB::table('roles')->whereNotNull('organization_id')->whereIn('name', ['User', 'Organization Member']);

        DB::table('role_has_permissions')
            ->whereIn('role_id', (clone $roles)->select('id'))
            ->whereIn('permission_id', DB::table('permissions')->where('name', 'users.read')->select('id'))
            ->delete();

        app(PermissionRegistrar::class)->forgetCachedPermissions();
        $roles->distinct()->pluck('organization_id')->each(fn (int $id) => app(CacheInvalidationService::class)->invalidateOrganizationCaches($id));
    }

    public function down(): void {}
};
