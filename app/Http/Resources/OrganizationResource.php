<?php

namespace App\Http\Resources;

use App\Models\Organization;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;

/**
 * @mixin Organization
 */
class OrganizationResource extends JsonResource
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
            'slug' => $this->slug,
            'description' => $this->description,
            'website' => $this->website,
            'logo' => $this->logo,
            'is_active' => $this->is_active,
            'settings' => $this->settings,
            'created_at' => $this->created_at?->toISOString(),
            'updated_at' => $this->updated_at?->toISOString(),

            // Conditional relationships
            'users' => UserResource::collection($this->whenLoaded('users')),
            'applications' => ApplicationResource::collection($this->whenLoaded('applications')),

            // Computed attributes
            'users_count' => $this->whenHas('users_count'),
            'applications_count' => $this->whenHas('applications_count'),

            // Security settings (only for admin)
            'security_settings' => $this->when(
                $request->user()?->isSuperAdmin() ||
                $request->user()?->organization_id === $this->id,
                $this->settings['security'] ?? []
            ),
        ];
    }
}
