<?php

namespace App\Http\Requests\v1;

use App\Services\Authentication\AccountSettingsTickets;
use Illuminate\Foundation\Http\FormRequest;

final class ChangeAccountSettingsRequest extends FormRequest
{
    public function rules(): array
    {
        $code = ['required', 'string', 'regex:/\A[0-9]{6}\z/'];

        return match ($this->route()->getActionMethod()) {
            'createValue', 'updateValue' => ['value' => ['required', 'string', 'max:65535']],
            'startEnrollment' => [
                'fields' => ['required', 'array:password'],
                'fields.password' => ['required', 'string', 'max:512'],
            ],
            'confirmEnrollment' => [
                'ticket' => ['required', 'string', 'regex:'.AccountSettingsTickets::TOKEN_PATTERN],
                'fields' => ['required', 'array:code,consent'],
                'fields.code' => $code,
                'fields.consent' => ['required', 'boolean:strict', 'accepted'],
            ],
            'disableEnrollment' => ['fields' => ['required', 'array:code'], 'fields.code' => $code],
            default => [],
        };
    }
}
