<?php

namespace App\Http\Requests\v1;

use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;

class StartAuthenticationChallengeRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return [
            'provider_id' => ['sometimes', 'required', 'string', 'max:100', 'regex:/\Acom\.epicnova\.authentication_provider\.[a-z][a-z0-9-]{0,39}\z/'],
            'identifier' => ['required', 'string', 'min:1', 'max:254'],
            'oauth_grant_request_id' => ['sometimes', 'required', 'uuid'],
            'client_id' => ['required', 'uuid'],
            'intent' => ['sometimes', Rule::in(['sign_in'])],
        ];
    }
}
