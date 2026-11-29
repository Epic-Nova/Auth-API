<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\OAuthClient;

final class ProviderMeshPrincipal
{
    public static function credential(string $setting): string
    {
        $file = getenv($setting);

        return is_string($file) && $file !== '' && is_file($file) && is_readable($file)
            ? trim((string) file_get_contents($file, length: 128))
            : '';
    }

    public static function allows(array $claims, string $scope): bool
    {
        $setting = match ($scope) {
            'mesh.registry.read' => 'INFRA_PROVIDER_MESH_READER_ID_FILE',
            'mesh.registry.write' => 'INFRA_PROVIDER_MESH_WRITER_ID_FILE',
            default => null,
        };
        if ($setting === null || ($claims['grant_type'] ?? null) !== 'client_credentials'
            || ($claims['aud'] ?? null) !== ['celestianova'] || ($claims['Scopes'] ?? null) !== [$scope]) {
            return false;
        }

        $expected = self::credential($setting);
        $client = $claims['client_id'] ?? null;
        if ($expected === '' || ! is_string($client) || ! hash_equals($expected, $client)
            || ($claims['sub'] ?? null) !== ['client_id:'.$client]) {
            return false;
        }

        $record = OAuthClient::query()->find($client);
        $identity = Authenticatable::query()->where('AuthenticatableType', 'Application')->find($client);

        return $identity?->getKey() === $client && $record?->getKey() === $client && $record->IsActive
            && $record->ApplicationIdentity === null && $record->AllowedScopes === [$scope]
            && $record->AllowedAudiences === ['celestianova'];
    }
}
