<?php

namespace App\Http\Requests;

use App\Models\BulkImportJob;
use App\Models\User;
use App\Services\UserRoleService;
use Closure;
use Illuminate\Foundation\Http\FormRequest;

class ImportUsersRequest extends FormRequest
{
    /**
     * Determine if the user is authorized to make this request.
     */
    public function authorize(): bool
    {
        return $this->user()->can('create', BulkImportJob::class)
            && (! $this->boolean('update_existing') || $this->user()->can('updateAny', User::class));
    }

    /**
     * Get the validation rules that apply to the request.
     */
    public function rules(): array
    {
        return [
            'file' => [
                'required',
                'file',
                'max:10240', // 10MB
                'mimes:csv,txt,json,xlsx,xls',
                'extensions:csv,json,xlsx,xls',
            ],
            'format' => [
                'required',
                'string',
                'in:csv,json,xlsx,xls',
            ],
            'organization_id' => [
                'required',
            ],
            'update_existing' => [
                'sometimes',
                'boolean',
            ],
            'skip_invalid' => [
                'sometimes',
                'boolean',
            ],
            'send_invitations' => [
                'sometimes',
                'boolean',
            ],
            'default_role' => [
                'bail',
                'sometimes',
                'nullable',
                'string',
                app(UserRoleService::class)->assignableRoleRule($this->user(), $this->user()->organization_id, 'name'),
                function (string $attribute, mixed $value, Closure $fail): void {
                    if (app(UserRoleService::class)->grantableRole($this->user(), $this->user()->organization_id, $value, (new User)->getDefaultGuardName()) === null) {
                        $fail('You cannot grant the specified default role');
                    }
                },
            ],
            'batch_size' => [
                'sometimes',
                'integer',
                'min:10',
                'max:500',
            ],
        ];
    }

    /**
     * Get custom messages for validator errors.
     */
    public function messages(): array
    {
        return [
            'organization_id.required' => 'Your account needs an organization to import users into',
            'file.required' => 'Please upload a file to import',
            'file.max' => 'File size must not exceed 10MB',
            'file.mimes' => 'File must be in CSV, JSON, or Excel format',
            'file.extensions' => 'File must be in CSV, JSON, or Excel format',
            'format.required' => 'File format is required',
            'format.in' => 'Invalid file format. Allowed: csv, json, xlsx, xls',
        ];
    }

    /**
     * Prepare the data for validation.
     */
    protected function prepareForValidation(): void
    {
        // Set organization context from authenticated user
        $this->merge([
            'organization_id' => $this->user()->organization_id,
        ]);

        // A multipart form can only send text
        foreach (['update_existing', 'skip_invalid', 'send_invitations'] as $flag) {
            if (in_array($this->input($flag), ['true', 'false'], true)) {
                $this->merge([$flag => $this->boolean($flag)]);
            }
        }

        // Infer format from file extension if not provided
        if (! $this->has('format') && $this->hasFile('file')) {
            $extension = strtolower($this->file('file')->getClientOriginalExtension());
            $this->merge(['format' => $extension]);
        }
    }
}
