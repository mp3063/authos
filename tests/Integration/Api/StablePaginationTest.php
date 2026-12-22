<?php

namespace Tests\Integration\Api;

use App\Models\Application;
use App\Models\AuditExport;
use App\Models\BulkImportJob;
use App\Models\CustomDomain;
use App\Models\CustomRole;
use App\Models\Invitation;
use App\Models\Organization;
use App\Models\User;
use App\Models\Webhook;
use App\Models\WebhookDelivery;
use App\Repositories\ApplicationRepository;
use App\Repositories\OrganizationRepository;
use App\Repositories\UserRepository;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Integration\IntegrationTestCase;

class StablePaginationTest extends IntegrationTestCase
{
    /**
     * @return array<string, array{string, string}>
     */
    public static function lists(): array
    {
        return [
            'applications' => ['applications', '/api/v1/applications'],
            'audit exports' => ['audit_exports', '/api/v1/enterprise/audit/exports'],
            'bulk jobs' => ['bulk_import_jobs', '/api/v1/bulk/imports'],
            'custom roles' => ['custom_roles', '/api/v1/organizations/{organization}/custom-roles'],
            'domains' => ['custom_domains', '/api/v1/enterprise/domains'],
            'invitations' => ['invitations', '/api/v1/organizations/{organization}/invitations'],
            'organization applications' => ['applications', '/api/v1/organizations/{organization}/applications'],
            'organization users' => ['users', '/api/v1/organizations/{organization}/users'],
            'organizations' => ['organizations', '/api/v1/organizations'],
            'user applications' => ['applications', '/api/v1/users/{user}/applications'],
            'user sessions' => ['oauth_access_tokens', '/api/v1/users/{user}/sessions'],
            'users' => ['users', '/api/v1/users'],
            'webhook deliveries' => ['webhook_deliveries', '/api/v1/webhooks/{webhook}/deliveries'],
            'webhooks' => ['webhooks', '/api/v1/webhooks'],
        ];
    }

    #[Test]
    #[DataProvider('lists')]
    public function it_orders_rows_with_the_same_time_by_their_key(string $table, string $uri): void
    {
        $this->freezeSecond();
        $organization = $this->createOrganization();
        $admin = $this->createApiSuperAdmin(['organization_id' => $organization->id]);
        $owned = ['organization_id' => $organization->id];
        $applications = Application::factory()->count(3)->create($owned);
        $applications->each(fn (Application $application) => $application->users()->attach($admin->id, ['granted_at' => now()]));
        AuditExport::factory()->count(3)->create($owned + ['user_id' => $admin->id]);
        BulkImportJob::factory()->count(3)->create($owned + ['created_by' => $admin->id]);
        CustomRole::factory()->count(3)->create($owned);
        CustomDomain::factory()->count(3)->create($owned);
        Invitation::factory()->count(3)->create($owned + ['inviter_id' => $admin->id]);
        Organization::factory()->count(2)->create();
        User::factory()->count(3)->create($owned);
        $webhook = Webhook::factory()->count(3)->create($owned)->first();
        WebhookDelivery::factory()->count(3)->create(['webhook_id' => $webhook->id]);
        foreach (range(1, 3) as $ignored) {
            $this->generateAccessToken($admin);
        }
        $url = strtr($uri, ['{organization}' => $organization->id, '{user}' => $admin->id, '{webhook}' => $webhook->id]);
        $this->actingAsApiUserWithToken($admin);

        DB::enableQueryLog();
        $ids = [];
        foreach ([1, 2] as $page) {
            $rows = $this->getJson("{$url}?per_page=2&page={$page}")->assertOk()->json('data');
            $ids = [...$ids, ...array_column($rows, 'id')];
        }

        $ordered = array_filter(
            array_column(DB::getQueryLog(), 'query'),
            fn (string $sql): bool => preg_match('/ from "'.$table.'" .*order by [^()]*"id" (asc|desc)( limit \d+ offset \d+)?$/', $sql) === 1,
        );
        $this->assertCount(2, $ordered);
        $this->assertGreaterThanOrEqual(3, count($ids));
        $this->assertSame($ids, array_values(array_unique($ids)));
    }

    #[Test]
    public function repository_pages_end_their_order_with_the_key(): void
    {
        $organization = $this->createOrganization();
        User::factory()->create(['organization_id' => $organization->id]);
        Application::factory()->create(['organization_id' => $organization->id]);
        DB::enableQueryLog();

        app(UserRepository::class)->paginate();
        app(UserRepository::class)->getOrganizationUsers($organization);
        app(ApplicationRepository::class)->getOrganizationApplications($organization);
        app(OrganizationRepository::class)->getWithUserCounts();

        $paged = preg_grep('/ limit \d+ offset \d+$/', array_column(DB::getQueryLog(), 'query'));
        $this->assertCount(4, $paged);
        $this->assertCount(4, preg_grep('/order by [^()]*"id" (asc|desc) limit/', $paged));
    }
}
