<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Services\Auth\SocialLinkAuditor;
use Illuminate\Console\Command;
use Illuminate\Support\Carbon;

class AuditSocialLinksCommand extends Command
{
    protected $signature = 'auth:audit-social-links {--before= : Only social_accounts links created before this time (default: now)}';

    protected $description = 'List social links that the old email match may have attached to existing accounts (report only)';

    public function handle(SocialLinkAuditor $auditor): int
    {
        $before = $this->option('before') ? Carbon::parse($this->option('before')) : now();
        $links = $auditor->suspiciousLinks($before);

        if ($links->isNotEmpty()) {
            $this->table(
                ['User', 'Email', 'Provider', 'Source', 'Reason', 'Linked at', 'User created at', 'Has password'],
                $links->map(fn (array $link): array => [
                    $link['user_id'],
                    $link['email'],
                    $link['provider'],
                    $link['source'],
                    $link['reason'],
                    $link['linked_at'] ?? '-',
                    $link['user_created_at'],
                    $link['has_password'] ? 'yes' : 'no',
                ])->all(),
            );
        }

        $this->line("Suspicious links: {$links->count()}");

        return self::SUCCESS;
    }
}
