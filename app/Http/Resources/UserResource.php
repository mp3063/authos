<?php

namespace App\Http\Resources;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Str;
use Override;

/**
 * @mixin User
 */
class UserResource extends JsonResource
{
    /**
     * Transform the resource into an array.
     *
     * @return array<string, mixed>
     */
    #[Override]
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'email' => $this->email,
            'name' => $this->name,
            'is_active' => $this->is_active,
            'avatar_url' => $this->avatarUrl(),
            'email_verified_at' => $this->email_verified_at?->toISOString(),
            'last_login_at' => $this->whenHas('last_login_at', fn (): ?string => $this->last_login_at?->toISOString()),
            'mfa_enabled' => $this->mfa_enabled,
            'organization_id' => $this->organization_id,
            'organization' => new OrganizationResource($this->whenLoaded('organization')),
            'roles' => RoleResource::collection($this->whenLoaded('roles')),
            'applications' => ApplicationResource::collection($this->whenLoaded('applications')),
            'created_at' => $this->created_at?->toISOString(),
            'updated_at' => $this->updated_at?->toISOString(),

            // Computed attributes
            'permissions' => $this->when($this->relationLoaded('roles'), function () {
                return $this->roles->flatMap->permissions->pluck('name')->unique()->values();
            }),

            'applications_count' => $this->when(
                isset($this->applications_count),
                $this->applications_count
            ),
        ];
    }

    private function avatarUrl(): ?string
    {
        if (blank($this->avatar)) {
            return null;
        }

        return Str::startsWith($this->avatar, ['http://', 'https://']) ? $this->avatar : Storage::disk('public')->url($this->avatar);
    }
}
