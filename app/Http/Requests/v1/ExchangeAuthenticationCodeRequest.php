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
            'grant_type' => ['required', Rule::in(['authorization_code', 'portal_refresh', 'portal_revoke'])],
            'code' => ['required_if:grant_type,authorization_code', 'prohibited_unless:grant_type,authorization_code', 'string', 'size:43', 'regex:/^[A-Za-z0-9_-]+$/'],
            'refresh_token' => ['required_unless:grant_type,authorization_code', 'prohibited_if:grant_type,authorization_code', 'string', 'regex:/\A[A-Za-z0-9_-]{43}\z/'],
            'operator' => ['sometimes', 'required', 'prohibited_unless:grant_type,portal_refresh', 'array:action,handle,device_code,code_verifier'],
            'operator.action' => ['required_with:operator', Rule::in(['open', 'renew', 'close'])],
            'operator.handle' => ['required_with:operator', 'string', 'regex:/\A[A-Za-z0-9_-]{43}\z/'],
            'operator.device_code' => ['required_if:operator.action,open', 'prohibited_unless:operator.action,open', 'string', 'regex:/\A[A-Za-z0-9_-]{43}\z/'],
            'operator.code_verifier' => ['required_if:operator.action,open', 'prohibited_unless:operator.action,open', 'string', 'regex:/\A[A-Za-z0-9_-]{43}\z/'],
            'oauth_grant_request_id' => ['sometimes', 'required', 'uuid', 'prohibited_unless:grant_type,authorization_code'],
            'client_id' => ['required', 'uuid'],
            'client_secret' => ['required', 'string', 'max:1024'],
            'response_mode' => ['sometimes', Rule::in(['identity_only'])],
            'include_portal_access' => ['sometimes', 'boolean'],
            'include_account_access' => ['sometimes', 'boolean'],
            'include_native_device_approval' => ['sometimes', 'boolean'],
        ];
    }
}
