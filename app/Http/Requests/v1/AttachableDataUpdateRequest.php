<?php

namespace App\Http\Requests\v1;

use App\Models\Authentication\AttachmentTarget;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;

class AttachableDataUpdateRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return [
            'AttachableDataName' => ['sometimes', 'string', 'max:64'],
            'AttachableDataCategory' => ['sometimes', 'nullable', 'string', 'max:64'],
            'AttachableDataDescription' => ['sometimes', 'nullable', 'string', 'max:256'],
            'AttachableForType' => ['sometimes', 'array', 'min:1'],
            'AttachableForType.*' => ['string', Rule::enum(AttachmentTarget::class)],
            'AuthenticationType' => ['sometimes', Rule::in(['NoAuthenticationNeeded', 'NeedsAuthentication', 'NeedsApproval', 'NeedsApprovalAndAuthentication'])],
            'MultiFactorAuthenticationType' => ['sometimes', Rule::in(['NoMultiFactorAuthenticationNeeded', 'UseMultiFactorIfAvailable', 'ForceMultiFactor'])],
            'AuthenticationAndOrApprovalOn' => ['nullable', 'array'],
            'AuthenticationAndOrApprovalOn.*' => ['string', Rule::in(['Execute', 'Create', 'Update', 'Delete'])],
            'AuthenticationProviderIdentifier' => ['nullable', 'ulid', 'exists:AuthenticationProviders,AuthenticationProviderIdentifier'],
            'ApprovalEntityIdentifier' => ['nullable', 'ulid', 'exists:ApprovalEntities,ApprovalEntityIdentifier'],
            'bIsUnique' => ['sometimes', 'boolean'],
            'bCanHaveMultiple' => ['sometimes', 'boolean'],
            'MaxAllowedCharacters' => ['sometimes', 'integer', 'min:1', 'max:65535'],
            'bInvertSafeList' => ['sometimes', 'boolean'],
            'bUseSafeList' => ['sometimes', 'boolean'],
            'SafeList' => ['nullable', 'string', 'max:1024'],
            'ValueMatch' => ['nullable', 'string', 'max:1024'],
            'ValueMatchType' => ['sometimes', Rule::in(['NoMatchType', 'Contains', 'StartsWith', 'EndsWith', 'RegExp'])],
            'AttachmentPossibility' => ['sometimes', 'array', 'min:1'],
            'AttachmentPossibility.*' => ['string', Rule::in(['OnAccountCreation', 'OnApplicationCreation', 'OnProfileCreation', 'InSettings', 'OnServerCreation'])],
            'AccessType' => ['sometimes', Rule::in(['NoAccess', 'PublicAvailable', 'NeedsAuthentication', 'NeedsExtraMultiFactorAuthenticationIfAvailable', 'TrustedApplicationsOnly'])],
        ];
    }
}
