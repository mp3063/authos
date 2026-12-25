<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Spatie\Permission\PermissionRegistrar;
use Symfony\Component\Console\Output\ConsoleOutput;

return new class extends Migration
{
    public function up(): void
    {
        DB::transaction(function (): void {
            DB::table('permissions')->where('guard_name', 'api')->orderBy('id')->get()->each($this->mergePermission(...));
            DB::table('roles')->where('guard_name', 'api')->orderBy('id')->get()->each($this->mergeRole(...));
        });

        app(PermissionRegistrar::class)->forgetCachedPermissions();
    }

    public function down(): void {}

    private function mergePermission(object $permission): void
    {
        $webId = $this->webCopyId('permissions', $permission);

        if ($webId === null) {
            DB::table('permissions')->where('id', $permission->id)->update(['guard_name' => 'web']);

            return;
        }

        $this->moveLinks('role_has_permissions', 'permission_id', $permission->id, $webId, ['role_id']);
        $this->moveLinks('model_has_permissions', 'permission_id', $permission->id, $webId, ['model_id', 'model_type'], ['organization_id']);
        DB::table('permissions')->where('id', $permission->id)->delete();
    }

    private function mergeRole(object $role): void
    {
        $webId = $this->webCopyId('roles', $role);

        if ($webId === null) {
            DB::table('roles')->where('id', $role->id)->update(['guard_name' => 'web']);

            return;
        }

        if (! $this->isSuperAdmin($role) && $this->permissionNames($role->id)->all() !== $this->permissionNames($webId)->all()) {
            $this->keepApart($role);

            return;
        }

        $this->moveLinks('model_has_roles', 'role_id', $role->id, $webId, ['model_id', 'model_type'], ['organization_id']);
        DB::table('role_has_permissions')->where('role_id', $role->id)->delete();
        DB::table('roles')->where('id', $role->id)->delete();
    }

    // Super admins are recognised by the name of the global role, so a renamed copy would end their access.
    private function isSuperAdmin(object $role): bool
    {
        return $role->organization_id === null && $role->name === 'Super Admin';
    }

    private function keepApart(object $role): void
    {
        $number = 1;

        do {
            $name = $role->name.($number === 1 ? ' (API)' : " (API {$number})");
            $number++;
        } while (DB::table('roles')->where('name', $name)->where('organization_id', $role->organization_id)->exists());

        DB::table('roles')->where('id', $role->id)->update(['name' => $name, 'guard_name' => 'web']);

        $message = "The two copies of the role \"{$role->name}\" (organization ".($role->organization_id ?? 'none').") have different permissions. The API copy is now the role \"{$name}\".";
        Log::warning($message);

        if (! app()->runningUnitTests()) {
            (new ConsoleOutput)->writeln($message);
        }
    }

    private function webCopyId(string $table, object $copy): ?int
    {
        $id = DB::table($table)->where('guard_name', 'web')->where('name', $copy->name)->where('organization_id', $copy->organization_id)->value('id');

        return $id === null ? null : (int) $id;
    }

    /**
     * @return Collection<int, string>
     */
    private function permissionNames(int $roleId): Collection
    {
        return DB::table('role_has_permissions')
            ->join('permissions', 'permissions.id', '=', 'role_has_permissions.permission_id')
            ->where('role_has_permissions.role_id', $roleId)
            ->distinct()
            ->pluck('permissions.name')
            ->sort()
            ->values();
    }

    /**
     * A link without an organization counts everywhere, so it wins over the same link with one.
     *
     * @param  list<string>  $identity
     */
    private function keepLinksWithoutOrganization(string $table, string $column, int $from, int $to, array $identity): void
    {
        DB::table($table)->where($column, $from)->whereNull('organization_id')->get($identity)
            ->each(fn (object $link) => DB::table($table)->where([$column => $to, ...(array) $link])->update(['organization_id' => null]));
    }

    /**
     * @param  list<string>  $identity
     * @param  list<string>  $extra
     */
    private function moveLinks(string $table, string $column, int $from, int $to, array $identity, array $extra = []): void
    {
        $links = DB::table("{$table} as old")
            ->where("old.{$column}", $from)
            ->whereNotExists(function (Builder $existing) use ($table, $column, $to, $identity): void {
                $existing->from("{$table} as kept")->where("kept.{$column}", $to);

                foreach ($identity as $key) {
                    $existing->whereColumn("kept.{$key}", "old.{$key}");
                }
            })
            ->get([...$identity, ...$extra]);

        foreach ($links->chunk(500) as $chunk) {
            DB::table($table)->insert($chunk->map(fn (object $link): array => [$column => $to, ...(array) $link])->values()->all());
        }

        if ($extra !== []) {
            $this->keepLinksWithoutOrganization($table, $column, $from, $to, $identity);
        }

        DB::table($table)->where($column, $from)->delete();
    }
};
