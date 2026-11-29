<?php

namespace App\Http\Requests\v1;

use App\Services\ServerLoginService;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Validator;

class InfrastructureAccessRequest extends FormRequest
{
    public const array BOOTSTRAP_CAPABILITIES = ['gateway.config.read', 'gateway.config.write', 'keyforge.kvs.read', 'keyforge.kvs.write'];

    public const array STORAGE_CAPABILITIES = ['storage.objects.read', 'storage.objects.write', 'storage.spds.grant'];

    public const array CAPABILITIES = [...self::BOOTSTRAP_CAPABILITIES, ...self::STORAGE_CAPABILITIES];

    public function authorize(): bool
    {
        $file = config('infrastructure.workload_verifier_token_file');
        $secret = is_string($file) && $file !== '' ? @file_get_contents($file, length: 64) : false;
        $credential = $this->header('X-Infra-Authority');

        return is_string($secret) && preg_match('/\A[A-Za-z0-9_-]{43}\z/', trim($secret)) === 1
            && is_string($credential) && hash_equals(trim($secret), $credential);
    }

    /**
     * Get the validation rules that apply to the request.
     *
     * @return array<string, array<mixed>>
     */
    public function rules(): array
    {
        $storage = in_array($this->input('capability'), self::STORAGE_CAPABILITIES, true);

        return [
            'shard_id' => ['required', 'string', 'regex:'.ServerLoginService::SHARD_IDENTIFIER_PATTERN],
            'capability' => ['required', 'string', Rule::in(self::CAPABILITIES)],
            'key' => [
                'required_if:capability,keyforge.kvs.read,keyforge.kvs.write',
                'string',
                'max:128',
                'regex:/\A[a-zA-Z0-9]+(?:[._-][a-zA-Z0-9]+)+\z/',
            ],
            'application_id' => [Rule::requiredIf($storage), 'string', 'uuid'],
            'account_id' => [Rule::requiredIf($storage), 'string', 'uuid'],
        ];
    }

    public function after(): array
    {
        return [
            function (Validator $validator): void {
                $capability = $this->input('capability');
                $fields = ['shard_id', 'capability'];
                if (in_array($capability, self::STORAGE_CAPABILITIES, true)) {
                    $fields = [...$fields, 'application_id', 'account_id'];
                } elseif (in_array($capability, ['keyforge.kvs.read', 'keyforge.kvs.write'], true)) {
                    $fields[] = 'key';
                }
                if (array_diff(array_keys($this->all()), $fields) !== []) {
                    $validator->errors()->add('request', 'Unexpected infrastructure access field.');
                }
            },
        ];
    }
}
