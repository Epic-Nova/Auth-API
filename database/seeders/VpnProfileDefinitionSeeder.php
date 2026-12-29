<?php

namespace Database\Seeders;

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachmentTarget;
use DomainException;
use Illuminate\Database\Seeder;

final class VpnProfileDefinitionSeeder extends Seeder
{
    public function run(): void
    {
        $policy = [
            'AttachableDataCategory' => 'VPN Profiles',
            'AttachableForType' => AttachmentTarget::Account->value,
            'bCanHaveMultiple' => true,
            'AccessType' => 'NoAccess',
            'AuthenticationType' => 'NeedsAuthentication',
            'MultiFactorAuthenticationType' => 'ForceMultiFactor',
            'AuthenticationAndOrApprovalOn' => null,
            'MaxAllowedCharacters' => 65536,
        ];
        $definition = AttachableData::query()->firstOrCreate(
            ['AttachableDataName' => AttachableData::VPN_PROFILE],
            ['AttachableDataDescription' => 'Encrypted, device-specific VPN profile envelope.', ...$policy],
        );
        if ($definition->getKey() !== AttachableData::VPN_PROFILE || $definition->only(array_keys($policy)) !== $policy) {
            throw new DomainException('The reserved auth.credential.vpn-profile-v1 definition conflicts with the required VPN profile policy.');
        }
    }
}
