<?php

namespace App\Http\Requests\v1;

use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;

class ExchangeAuthenticationCodeRequest extends FormRequest
{
    protected function prepareForValidation(): void
    {
        if (! $this->filled('client_id') && is_string($this->getUser()) && $this->getUser() !== '') {
            $this->merge(['client_id' => $this->getUser()]);
        }

        if (! $this->filled('client_secret') && is_string($this->getPassword()) && $this->getPassword() !== '') {
            $this->merge(['client_secret' => $this->getPassword()]);
        }
    }

    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return [
            'grant_type' => ['required', Rule::in(['authorization_code'])],
            'code' => ['required', 'string', 'size:43', 'regex:/^[A-Za-z0-9_-]+$/'],
            'client_id' => ['required', 'uuid'],
            'client_secret' => ['required', 'string', 'max:1024'],
            'response_mode' => ['sometimes', Rule::in(['identity_only'])],
            'include_portal_access' => ['sometimes', 'boolean'],
            'include_account_access' => ['sometimes', 'boolean'],
            'include_native_device_approval' => ['sometimes', 'boolean'],
        ];
    }
}
