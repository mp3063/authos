<?php

namespace App\Http\Resources;

use App\Models\Application;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;

/**
 * @mixin Application
 */
class ApplicationResource extends JsonResource
{
    /**
     * Transform the resource into an array.
     *
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'description' => data_get($this->settings, 'description'),
            'client_id' => $this->client_id,
            'redirect_uris' => $this->redirect_uris,
            'scopes' => $this->scopes,
            'is_active' => $this->is_active,
            'organization_id' => $this->organization_id,
            'created_at' => $this->created_at?->toISOString(),
            'updated_at' => $this->updated_at?->toISOString(),

            // Relationships
            'organization' => new OrganizationResource($this->whenLoaded('organization')),
            'users' => UserResource::collection($this->whenLoaded('users')),
            'groups' => ApplicationGroupResource::collection($this->whenLoaded('groups')),

            // Computed attributes
            'users_count' => $this->relationLoaded('users')
                ? $this->users->count()
                : $this->whenCounted('users', default: fn (): int => $this->users()->count()),
        ];
    }
}
