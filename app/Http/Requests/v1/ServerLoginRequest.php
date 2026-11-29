<?php

namespace App\Http\Requests\v1;

use App\Services\ServerLoginService;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Validator;

class ServerLoginRequest extends FormRequest
{
    public function rules(): array
    {
        return [
            'application_id' => ['required', 'string', 'regex:'.ServerLoginService::SHARD_IDENTIFIER_PATTERN],
            'instance_id' => ['required', 'string', 'regex:'.ServerLoginService::IDENTIFIER_PATTERN],
        ];
    }

    public function after(): array
    {
        return [
            function (Validator $validator): void {
                if (array_diff(array_keys($this->all()), array_keys($this->rules())) !== []) {
                    $validator->errors()->add('request', 'Only application_id and instance_id are accepted.');
                }
            },
        ];
    }
}
