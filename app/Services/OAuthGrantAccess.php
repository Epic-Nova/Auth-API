<?php

namespace App\Services;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\OAuthClient;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Services\Authentication\LoginProfileSelection;
use App\Services\Authentication\PortalAccountAccess;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use SensitiveParameter;
use Throwable;

/** An approval narrows a verified app credential. It never grants any ordinary JWT privilege. */
final class OAuthGrantAccess
{
    public function __construct(
        private EndpointSchemaPublication $publication,
        private LoginProfileSelection $profiles,
        private OAuthGrantResources $resources,
        private BearerTokenService $tokens,
    ) {}

    public function context(): string
    {
        return hash('sha256', json_encode([config('infrastructure.auth_identity_uuid'), config('infrastructure.auth_shard_identifier'),
            config('developer.context')], JSON_THROW_ON_ERROR));
    }

    /** @return array{scopes:list<string>,resources:array} */
    public function available(string $owner, ?string $profile, string $zone, ?array $claims): array
    {
        $empty = ['scopes' => [], 'resources' => []];
        $server = $this->publication->configuredServer();
        if (! $server?->authenticatable()->exists() || BannedAuthenticatable::blocksGlobalAccess($owner)
            || ($profile !== null && ! $this->profiles->find($owner, $profile))) {
            return $empty;
        }
        $identity = Authenticatable::query()->where('AuthenticatableType', 'Account')
            ->whereHas('account', fn ($query) => $query->whereNull('ClosedAt'))
            ->with(['account', 'roles.scopes', 'roles.permissions', 'permissions'])->find($owner);
        if ($identity?->getKey() !== $owner) {
            return $empty;
        }

        $roles = $identity->roles->filter(fn ($role) => $claims === null || in_array($role->getKey(), $claims['Roles'], true));
        if ($zone === OAuthGrantCatalog::NETWORK && ! $roles->containsStrict('RoleIdentifier', NetworkApplicationOwnership::ROLE)) {
            return $empty;
        }

        $scopes = $roles->flatMap->scopes->whereStrict('ScopeShard', $server->ShardIdentifier)
            ->where('bIsActive', true)->keyBy('ScopeIdentifier');
        $permissions = $identity->permissions->concat($roles->flatMap->permissions)
            ->where('bIsActive', true)->keyBy('PermissionIdentifier');
        $eligible = [];
        foreach (OAuthGrantCatalog::access() as $row) {
            if (in_array($zone, $row['zones'], true) && isset($scopes[$row['scope']])
                && ($permissions[$row['permission']]->PermissionScope ?? null) === $row['scope']
                && ($claims === null || in_array($row['permission'], $claims['Permissions'], true))) {
                $eligible[$row['scope']] = $row['type'];
            }
        }
        if ($eligible === []) {
            return $empty;
        }

        $resources = array_values(array_filter($this->resources->available($identity->account, $profile, $zone),
            fn ($resource) => in_array($resource['type'], $eligible, true)));

        return ['scopes' => array_keys(array_intersect($eligible, array_column($resources, 'type'))), 'resources' => $resources];
    }

    /** @return list<array{id:string,name:string,audience:string,scopes:list<string>}> */
    public function clients(array $allowed, ?string $id): array
    {
        if ($allowed === []) {
            return [];
        }
        $clients = OAuthClient::query()->where('IsActive', true)
            ->when($id !== null, fn ($query) => $query->whereKey($id))
            ->whereJsonContains('AllowedAudiences', OAuthGrantCatalog::AUDIENCE)
            ->orderBy('OAuthClientIdentifier')->lazy(64);
        $result = [];
        foreach ($clients as $client) {
            if ($this->eligible($client) && ($scopes = array_values(array_intersect($client->AllowedScopes, $allowed))) !== []) {
                $result[] = ['id' => $client->getKey(), 'name' => $client->ClientName, 'audience' => OAuthGrantCatalog::AUDIENCE, 'scopes' => $scopes];
                if (count($result) === 32) {
                    break;
                }
            }
        }

        return $result;
    }

    private function eligible(OAuthClient $client): bool
    {
        $scopes = $client->AllowedScopes;

        return $client->IsActive && ! $client->isSyntheticProbe() && $client->AllowedAudiences === [OAuthGrantCatalog::AUDIENCE]
            && is_array($scopes) && array_is_list($scopes) && count($scopes) > 0 && count($scopes) <= 32
            && count(array_filter($scopes, 'is_string')) === count($scopes) && count(array_unique($scopes)) === count($scopes)
            && array_diff($scopes, array_column(OAuthGrantCatalog::access(), 'scope')) === []
            && trim($client->ClientName) !== '' && preg_match('/\A[^\p{C}\p{Zl}\p{Zp}]{1,128}\z/u', $client->ClientName)
            && DeveloperAccess::permitsIssue($client)
            && Authenticatable::query()->where('AuthenticatableType', 'Application')->whereKey($client->getKey())->exists();
    }

    /** Rebuild the exact reviewed set, both before consent and on every use. */
    public function review(string $owner, ?string $profile, array $input, ?array $claims): array
    {
        $client = OAuthClient::query()->find($input['client_id']);
        abort_unless($client?->getKey() === $input['client_id'] && $this->eligible($client), 403);
        $available = $this->available($owner, $profile, $input['zone'], $claims);
        $types = array_unique(array_column($input['resources'], 'type'));
        $pairs = array_filter(OAuthGrantCatalog::access(), fn ($row) => in_array($row['scope'], $input['scopes'], true)
            && in_array($row['permission'], $input['permissions'], true) && in_array($row['type'], $types, true));
        abort_unless(count($pairs) === count($input['scopes']) && count($pairs) === count($input['permissions'])
            && ! array_diff($types, array_column($pairs, 'type')), 422, 'Select matching scopes, permissions and resource types.');
        abort_if(array_diff($input['scopes'], $client->AllowedScopes) || array_diff($input['scopes'], $available['scopes']), 403);

        $resources = [];
        foreach ($input['resources'] as $resource) {
            $key = $resource['type'].'/'.$resource['id'];
            abort_if(isset($resources[$key]), 422, 'Repeated resource.');
            abort_unless(collect($available['resources'])->contains(fn ($item) => $item['type'] === $resource['type'] && $item['id'] === $resource['id']), 403);
            $resources[$key] = ['type' => $resource['type'], 'id' => $resource['id']];
        }

        $revision = hash('sha256', json_encode($client->getAttributes(), JSON_THROW_ON_ERROR));

        return [['client_id' => $client->getKey(), 'client_name' => $client->ClientName, 'audience' => OAuthGrantCatalog::AUDIENCE,
            'zone' => $input['zone'], 'scopes' => $input['scopes'], 'permissions' => $input['permissions'], 'resources' => array_values($resources)], $revision];
    }

    /** Call from a trusted resource handler, with the owner, zone, type, ID and action resolved server-side. */
    public function allows(#[SensitiveParameter] string $clientBearer, string $grantId, string $owner, string $zone, string $type, string $id, string $action): bool
    {
        try {
            $pair = OAuthGrantCatalog::find($type, $action);
            if (! $pair || ! in_array($zone, $pair['zones'], true) || ! Str::isUuid($grantId) || ! Str::isUuid($owner)) {
                return false;
            }
            $now = now()->timestamp;
            $claims = $this->tokens->resolvePayloadFromBearer($clientBearer);
            $clientId = $claims['client_id'] ?? null;
            if (($claims['grant_type'] ?? null) !== 'client_credentials' || ! is_string($clientId)
                || ($claims['sub'] ?? null) !== ['client_id:'.$clientId] || ($claims['aud'] ?? null) !== [OAuthGrantCatalog::AUDIENCE]
                || ($claims['iss'] ?? null) !== config('auth.jwt.issuer') || ($claims['Permissions'] ?? null) !== [] || ($claims['Roles'] ?? null) !== []
                || ($claims['nbf'] ?? PHP_INT_MAX) > $now || ($claims['exp'] ?? 0) <= $now || ! in_array($pair['scope'], $claims['Scopes'] ?? [], true)) {
                return false;
            }
            $record = DB::connection('AuthConnection')->table('OAuthGrants')->where('GrantIdentifier', $grantId)
                ->where('AccountIdentifier', $owner)->where('State', 'approved')->where('ExpiresAt', '>', $now)
                ->where('ContextRevision', $this->context())->first();
            if (! $record || $record->AccountIdentifier !== $owner || $record->GrantIdentifier !== $grantId) {
                return false;
            }
            $portal = OAuthClient::query()->find($record->PortalClientIdentifier);
            if (! $portal || ! app(PortalAccountAccess::class)->allows($portal)) {
                return false;
            }
            $grant = json_decode($record->Review, true, flags: JSON_THROW_ON_ERROR);
            if ($grant['client_id'] !== $clientId || $grant['zone'] !== $zone || $grant['audience'] !== OAuthGrantCatalog::AUDIENCE
                || ! in_array($pair['scope'], $grant['scopes'], true) || ! in_array($pair['permission'], $grant['permissions'], true)
                || ! collect($grant['resources'])->contains(fn ($resource) => $resource['type'] === $type && $resource['id'] === $id)) {
                return false;
            }
            [$current, $revision] = $this->review($owner, $record->ProfileIdentifier, $grant, null);

            return $revision === $record->ClientRevision && $grant == $current;
        } catch (Throwable) {
            return false;
        }
    }
}
