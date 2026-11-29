<?php

namespace App\Http\Requests\v1;

use App\Services\Authentication\LoginProfileSelection;
use Illuminate\Foundation\Http\FormRequest;

class SubmitAuthenticationChallengeStepRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        [$field, $validation] = match ($this->route('stepId')) {
            'password' => ['password', ['string', 'min:1', 'max:512']],
            LoginProfileSelection::STEP => [LoginProfileSelection::FIELD, ['string', 'ulid']],
            default => ['code', ['string', 'regex:/^[0-9]{6}$/']],
        };

        return [
            'client_id' => ['required', 'uuid'],
            'submission_nonce' => ['required', 'string', 'size:43', 'regex:/^[A-Za-z0-9_-]+$/'],
            'fields' => ['required_without:provider', 'prohibits:provider', 'array:'.$field, 'size:1'],
            'fields.'.$field => ['required_with:fields', ...$validation],
            'provider' => ['required_without:fields', 'prohibits:fields', 'array:id,fields', 'size:2'],
            'provider.id' => ['required_with:provider', 'string', 'max:100', 'regex:/\Acom\.epicnova\.authentication_provider\.[a-z][a-z0-9-]{0,39}\z/'],
            'provider.fields' => ['required_with:provider', 'array:'.$field, 'size:1'],
            'provider.fields.'.$field => ['required_with:provider', ...$validation],
        ];
    }
}
