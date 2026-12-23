<?php

namespace App\Http\Requests\User;

use App\Models\Organization;
use App\Models\User;
use App\Rules\MemberPassword;
use App\Services\UserRoleService;
use Illuminate\Contracts\Validation\Validator;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Validation\Rule;

class StoreUserRequest extends FormRequest
{
    /**
     * Determine if the user is authorized to make this request.
     */
    public function authorize(): bool
    {
        return $this->user()->can('create', User::class);
    }

    /**
     * Get the validation rules that apply to the request.
     */
    public function rules(): array
    {
        return [
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'email', 'unique:users,email', 'max:255'],
            'password' => [
                'required',
                'string',
                MemberPassword::for($this->user()->isSuperAdmin() ? Organization::find($this->integer('organization_id')) : $this->user()),
            ],
            'organization_id' => [
                'required',
                'integer',
                Rule::exists('organizations', 'id')->withoutTrashed(),
                ...($this->user()->isSuperAdmin() ? [] : [Rule::in([$this->user()->organization_id])]),
            ],
            'profile' => ['sometimes', 'array'],
            'profile.timezone' => ['sometimes', 'string', 'timezone'],
            'profile.language' => ['sometimes', 'string', 'in:en,es,fr,de,it,pt,nl,ru,ja,zh'],
            'profile.theme' => ['sometimes', 'string', 'in:light,dark,auto'],
            'profile.department' => ['sometimes', 'string', 'max:100'],
            'profile.job_title' => ['sometimes', 'string', 'max:100'],
            'roles' => ['sometimes', 'array'],
            'roles.*' => [
                'string',
                app(UserRoleService::class)
                    ->assignableRoleRule($this->user(), $this->integer('organization_id'), 'name')
                    ->where('guard_name', 'api'),
            ],
        ];
    }

    /**
     * Get custom error messages for validator.
     */
    public function messages(): array
    {
        return [
            'name.required' => 'User name is required',
            'email.required' => 'Email address is required',
            'email.unique' => 'This email address is already registered',
            'password.required' => 'Password is required',
            'organization_id.required' => 'Organization is required',
            'organization_id.exists' => 'Selected organization does not exist',
            'roles.*.exists' => 'One or more selected roles do not exist',
        ];
    }

    /**
     * Handle a failed validation attempt.
     */
    protected function failedValidation(Validator $validator)
    {
        throw new HttpResponseException(
            response()->json([
                'error' => 'validation_failed',
                'error_description' => 'The given data was invalid.',
                'details' => $validator->errors(),
            ], 422)
        );
    }

    /**
     * Get roles with default fallback.
     */
    public function getRoles(): array
    {
        return $this->input('roles', ['User']);
    }
}
