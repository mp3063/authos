<?php

namespace Tests\Integration\BulkOperations;

use App\Models\User;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use Tests\Integration\IntegrationTestCase;

class ImportRowIsAtomicTest extends IntegrationTestCase
{
    #[Test]
    public function a_row_that_fails_halfway_leaves_no_user_and_does_not_stop_the_others(): void
    {
        $owner = $this->createApiOrganizationOwner();
        Event::listen('eloquent.created: '.User::class, fn (User $user) => throw_if($user->email === 'broken@example.com', RuntimeException::class));
        $rows = implode("\n", ['email,name,password,role', 'broken@example.com,Broken,Correct-Horse-1,User', 'fine@example.com,Fine,Correct-Horse-1,User']);

        $this->actingAsApiUserWithToken($owner)->post("/api/v1/organizations/{$owner->organization_id}/bulk/import-users", [
            'file' => UploadedFile::fake()->createWithContent('users.csv', $rows),
        ], ['Accept' => 'application/json'])->assertSuccessful();

        $this->assertDatabaseMissing('users', ['email' => 'broken@example.com']);
        $this->assertCount(1, $this->assignedRolesNamed(User::where('email', 'fine@example.com')->sole(), 'User'));
    }
}
