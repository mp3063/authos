<?php

namespace App\Http\Requests\Organization;

use App\Models\Organization;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Support\Str;

class StoreOrganizationRequest extends FormRequest
{
    /**
     * Determine if the user is authorized to make this request.
     */
    public function authorize(): bool
    {
        return $this->user()->can('create', Organization::class);
    }

    /**
     * Get the validation rules that apply to the request.
     */
    public function rules(): array
    {
        return [
            'name' => ['required', 'string', 'max:255'],
            'slug' => ['sometimes', 'string', 'max:255', 'unique:organizations,slug', 'regex:/^[a-z0-9-]+$/'],
            'description' => ['sometimes', 'string', 'max:1000'],
            'website' => ['sometimes', 'url', 'max:255'],
            'settings' => ['sometimes', 'array'],
            'settings.allow_registration' => ['sometimes', 'boolean'],
            'settings.require_email_verification' => ['sometimes', 'boolean'],
            'settings.require_mfa' => ['sometimes', 'boolean'],
            'settings.password_policy' => ['sometimes', 'array'],
            'settings.password_policy.min_length' => ['sometimes', 'integer', 'min:6', 'max:128'],
            'settings.password_policy.require_uppercase' => ['sometimes', 'boolean'],
            'settings.password_policy.require_lowercase' => ['sometimes', 'boolean'],
            'settings.password_policy.require_numbers' => ['sometimes', 'boolean'],
            'settings.password_policy.require_symbols' => ['sometimes', 'boolean'],
            'settings.session_timeout' => ['sometimes', 'nullable', 'integer', 'min:'.Organization::MIN_SESSION_TIMEOUT, 'max:'.Organization::MAX_SESSION_TIMEOUT],
            'settings.allowed_domains' => ['sometimes', 'array'],
            'settings.allowed_domains.*' => ['string', 'regex:/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/'],
            'settings.branding' => ['sometimes', 'array'],
            'settings.branding.logo_url' => ['sometimes', 'string', 'url', 'max:2048'],
            'settings.branding.primary_color' => ['sometimes', 'string', 'regex:/^#[0-9A-Fa-f]{6}$/'],
            'settings.branding.secondary_color' => ['sometimes', 'string', 'regex:/^#[0-9A-Fa-f]{6}$/'],
            'is_active' => ['sometimes', 'boolean'],
        ];
    }

    /**
     * Get custom error messages for validator.
     */
    public function messages(): array
    {
        return [
            'name.required' => 'The name field is required.',
            'slug.unique' => 'This organization slug is already taken',
            'slug.regex' => 'Organization slug can only contain lowercase letters, numbers, and hyphens',
            'settings.password_policy.min_length.min' => 'Password minimum length must be at least 6 characters',
            'settings.allowed_domains.*.regex' => 'Please provide valid domain names',
            'settings.branding.primary_color.regex' => 'Primary color must be a valid hex color (e.g., #3B82F6)',
            'settings.branding.secondary_color.regex' => 'Secondary color must be a valid hex color (e.g., #64748B)',
        ];
    }

    /**
     * Prepare the data for validation.
     */
    protected function prepareForValidation()
    {
        // Auto-generate slug if not provided
        if (! $this->has('slug') && $this->has('name') && ! empty($this->name)) {
            $this->merge([
                'slug' => $this->generateUniqueSlug($this->name),
            ]);
        }
    }

    /**
     * Generate a unique slug from name.
     */
    private function generateUniqueSlug(string $name): string
    {
        $baseSlug = Str::slug($name);
        $slug = $baseSlug;
        $counter = 1;

        while (Organization::where('slug', $slug)->exists()) {
            $slug = $baseSlug.'-'.$counter;
            $counter++;
        }

        return $slug;
    }
}
