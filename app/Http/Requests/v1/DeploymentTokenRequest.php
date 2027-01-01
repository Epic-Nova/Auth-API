<?php

namespace App\Http\Requests\v1;

use App\Services\Authentication\DeploymentPolicy;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;

final class DeploymentTokenRequest extends FormRequest
{
    /** Keep target selection out of the query string and validate the unmodified JSON. */
    public function validationData(): array
    {
        $raw = $this->getContent();

        return ['target' => $this->isJson() && $this->query() === [] && strlen($raw) <= 512
            ? json_decode($raw, true, 4)
            : null];
    }

    public function rules(): array
    {
        return [
            'target' => ['required', 'array:environment,deployment,shard,bMinimizeTokenSize,network'],
            'target.environment' => ['required', Rule::in(DeploymentPolicy::ENVIRONMENTS)],
            'target.deployment' => ['required', Rule::in(DeploymentPolicy::DEPLOYMENTS)],
            'target.network' => ['sometimes', 'string', 'regex:~\A[a-z][a-z0-9-]{0,46}\z~'],
            'target.shard' => ['required', 'string', 'regex:'.DeploymentPolicy::SHARD_PATTERN],
            'target.bMinimizeTokenSize' => ['sometimes', 'boolean:strict'],
        ];
    }
}
