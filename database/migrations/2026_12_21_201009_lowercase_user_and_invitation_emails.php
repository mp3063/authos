<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        $collisions = $this->collidingUserIds();

        if ($collisions !== []) {
            throw new RuntimeException('Users have emails that differ only in case. Merge or rename them, then migrate again. User ids: '.implode('; ', $collisions));
        }

        foreach (['users', 'invitations', 'account_lockouts', 'failed_login_attempts'] as $table) {
            DB::table($table)
                ->whereRaw('email <> lower(email)')
                ->select(['id', 'email'])
                ->eachById(fn (object $row) => DB::table($table)->where('id', $row->id)->update(['email' => strtolower($row->email)]));
        }

        $this->lowercaseResetTokens();
    }

    public function down(): void {}

    private function lowercaseResetTokens(): void
    {
        $tokens = DB::table('password_reset_tokens');

        (clone $tokens)->whereRaw('email <> lower(email)')->get()->each(function (object $row) use ($tokens): void {
            $email = strtolower($row->email);
            $existing = (clone $tokens)->where('email', $email)->first();

            if ($email === $row->email) {
                return;
            }

            if ($existing !== null && $existing->created_at >= $row->created_at) {
                (clone $tokens)->where('email', $row->email)->delete();

                return;
            }

            (clone $tokens)->where('email', $email)->delete();
            (clone $tokens)->where('email', $row->email)->update(['email' => $email]);
        });
    }

    /**
     * @return array<int, string>
     */
    private function collidingUserIds(): array
    {
        return DB::table('users')
            ->selectRaw('lower(email) as address')
            ->groupByRaw('lower(email)')
            ->havingRaw('count(*) > 1')
            ->pluck('address')
            ->flatMap(fn (string $address) => DB::table('users')
                ->whereRaw('lower(email) = ?', [$address])
                ->orderBy('id')
                ->get(['id', 'email'])
                ->groupBy(fn (object $user) => strtolower($user->email))
                ->filter(fn ($users) => $users->count() > 1)
                ->map(fn ($users) => $users->pluck('id')->implode(', '))
                ->values())
            ->all();
    }
};
