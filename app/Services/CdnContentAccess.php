<?php

namespace App\Services;

use App\Models\Authentication\Account;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\Profile;
use App\Services\Authentication\NativeOperatorAccess;
use App\Services\Authentication\PortalAccountAccess;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Facades\DB;
use JsonException;
use RuntimeException;

final class CdnContentAccess
{
    public const string CAPABILITY = 'cdn.content.read';

    public const string AUDIENCE = 'com.epicnova.cdn';

    public const string PORTAL_READ = 'com.epicnova.permissions.cdn.content.read';

    public const string PORTAL_MANAGE_POLICY = 'com.epicnova.permissions.cdn.policy.manage';

    public function __construct(
        private readonly BearerTokenService $tokens,
        private readonly NetworkApplicationOwnership $networkOwnership,
    ) {}

    /** @return array{account: Account, scoped: bool, can_manage_policies: bool, is_network_admin: bool}|null */
    public function actor(?string $token): ?array
    {
        if ($token === null || strlen($token) > 8192) {
            return null;
        }

        try {
            $claims = $this->tokens->resolvePayloadFromBearer($token);
        } catch (RuntimeException) {
            return null;
        }

        $now = now()->timestamp;
        if (($claims['iss'] ?? null) !== config('auth.jwt.issuer')
            || ! is_int($claims['iat'] ?? null) || $claims['iat'] > $now
            || ! is_int($claims['nbf'] ?? null) || $claims['nbf'] > $now
            || ! is_int($claims['exp'] ?? null) || $claims['exp'] <= $now
            || ! is_array($claims['sub'] ?? null) || ! array_is_list($claims['sub'])) {
            return null;
        }

        $accountId = $this->subject($claims['sub'], 'account_id:');
        if ($accountId === null || $this->subject($claims['sub'], 'authenticatable_id:') !== $accountId) {
            return null;
        }

        $issuedTo = IssuedToken::query()->whereKey($claims['jti'])
            ->where('TokenType', 'Access')->where('TokenState', 'Active')->value('IssuedToAuthenticatable');
        $account = $issuedTo === $accountId ? $this->activeAccount($accountId) : null;
        if ($account === null) {
            return null;
        }

        $audiences = $claims['aud'] ?? null;
        $scopes = $claims['Scopes'] ?? null;
        $portal = (($claims['token_use'] ?? null) === PortalAccountAccess::USE && $audiences === [PortalAccountAccess::AUDIENCE])
            || NativeOperatorAccess::recognizes($claims);
        $permissions = is_array($claims['Permissions'] ?? null) ? $claims['Permissions'] : [];
        $ordinaryCdnScope = is_array($audiences) && array_is_list($audiences) && in_array(self::AUDIENCE, $audiences, true)
            && is_array($scopes) && array_is_list($scopes) && in_array(self::CAPABILITY, $scopes, true);
        $isNetworkAdmin = ($portal || $ordinaryCdnScope)
            && $this->networkOwnership->verifiedOwner($claims)?->getKey() === $accountId;

        return [
            'account' => $account,
            'scoped' => $isNetworkAdmin || $ordinaryCdnScope || ($portal && in_array(self::PORTAL_READ, $permissions, true)),
            'can_manage_policies' => $portal && in_array(self::PORTAL_MANAGE_POLICY, $permissions, true),
            'is_network_admin' => $isNetworkAdmin,
        ];
    }

    public function allowsManagement(CdnAssetSelection $asset, array $actor): bool
    {
        if (! $actor['can_manage_policies']) {
            return false;
        }

        return $asset->hasOwnerNamespace()
            ? $this->owner($asset) === $actor['account']->getKey()
            : $asset->visibility === 'Protected' && $actor['is_network_admin'];
    }

    /** @return array{grant_accounts: list<string>, allow_authenticated: bool}|null */
    public function policy(CdnAssetSelection $asset, bool $lock = false): ?array
    {
        $record = $this->rules()->where('AssetDigest', $asset->digest())
            ->when($lock, fn ($query) => $query->lockForUpdate())->first();
        if ($record === null || ! $this->matches($record, $asset)) {
            return null;
        }
        $accounts = json_decode($record->GrantAccounts, true, 4);

        return self::validGrants($accounts) ? [
            'grant_accounts' => $accounts,
            'allow_authenticated' => (bool) $record->AllowAuthenticated,
        ] : null;
    }

    /**
     * @param  list<CdnAssetSelection>  $assets
     * @param  array{account: Account, is_network_admin: bool}  $actor
     * @return list<bool>
     */
    public function resourceAccess(array $assets, array $actor): array
    {
        if ($actor['is_network_admin']) {
            return array_fill(0, count($assets), true);
        }

        $digests = array_map(fn (CdnAssetSelection $asset): string => $asset->digest(), $assets);
        $policies = $this->rules()->whereIn('AssetDigest', array_unique($digests))->get()->keyBy('AssetDigest');
        $candidates = [];
        foreach ($assets as $index => $asset) {
            $policy = $policies->get($digests[$index]);
            if ($policy !== null && $this->matches($policy, $asset)) {
                $candidates[$index] = $asset;
            }
        }

        $owners = $this->owners($candidates);
        $allowed = array_fill(0, count($assets), false);
        foreach ($candidates as $index => $asset) {
            $allowed[$index] = $this->allowsResource($asset, $actor['account']->getKey(), $owners[$index], $policies->get($digests[$index]));
        }

        return $allowed;
    }

    private function allowsResource(CdnAssetSelection $asset, string $account, ?string $owner, object $policy): bool
    {
        if ($asset->hasOwnerNamespace() && $owner === null) {
            return false;
        }

        if ($owner === $account || ($asset->visibility === 'Protected' && (bool) $policy->AllowAuthenticated)) {
            return true;
        }

        try {
            $accounts = json_decode($policy->GrantAccounts, true, 4, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return false;
        }

        return self::validGrants($accounts) && in_array($account, $accounts, true);
    }

    /** @param list<string> $grants */
    public function publish(CdnAssetSelection $asset, array $grants, bool $allowAuthenticated): bool
    {
        if (! self::validGrants($grants) || ($allowAuthenticated && $asset->visibility !== 'Protected')
            || ($asset->hasOwnerNamespace() && $this->owner($asset) === null)) {
            return false;
        }

        $this->rules()->upsert([[
            'AssetDigest' => $asset->digest(),
            'Reference' => $asset->reference,
            'Version' => $asset->version,
            'Environment' => $asset->environment,
            'Deployment' => $asset->deployment,
            'Sha256' => $asset->sha256,
            'GrantAccounts' => json_encode(array_values(array_unique($grants)), JSON_THROW_ON_ERROR),
            'AllowAuthenticated' => $allowAuthenticated,
        ]], ['AssetDigest'], ['GrantAccounts', 'AllowAuthenticated']);

        return true;
    }

    public function revoke(CdnAssetSelection $asset): void
    {
        $this->rules()->where('AssetDigest', $asset->digest())->delete();
    }

    public static function validGrants(mixed $accounts): bool
    {
        return is_array($accounts) && array_is_list($accounts) && count($accounts) <= 128
            && array_all($accounts, static fn (mixed $account): bool => self::canonicalUuid($account));
    }

    private static function canonicalUuid(mixed $value): bool
    {
        return is_string($value) && preg_match('~\A'.CdnAssetSelection::UUID.'\z~', $value) === 1;
    }

    /** @param list<mixed> $subjects */
    private function subject(array $subjects, string $prefix): ?string
    {
        $matching = array_values(array_filter($subjects, static fn (mixed $subject): bool => is_string($subject) && str_starts_with($subject, $prefix)));
        $identifier = count($matching) === 1 ? substr($matching[0], strlen($prefix)) : null;

        return self::canonicalUuid($identifier) ? $identifier : null;
    }

    private function activeAccount(string $id): ?Account
    {
        $account = Account::query()->whereKey($id)->whereNull('ClosedAt')
            ->whereHas('authenticatable', fn (Builder $identity) => $identity->where('AuthenticatableType', 'Account'))->first();

        return $account?->getKey() === $id ? $account : null;
    }

    private function owner(CdnAssetSelection $asset): ?string
    {
        return $this->owners([$asset])[0];
    }

    /**
     * @param  array<int, CdnAssetSelection>  $assets
     * @return array<int, string|null>
     */
    private function owners(array $assets): array
    {
        $applicationIds = array_unique(array_filter(array_column($assets, 'application')));
        $applications = Authenticatable::query()->where('AuthenticatableType', 'Application')
            ->whereKey($applicationIds)->pluck('ApplicationOwnerAccountIdentifier', 'AuthenticatableIdentifier');
        $profileIds = array_unique(array_filter(array_column($assets, 'profile')));
        $profiles = Profile::query()->where('ProfileStatus', 'Active')->whereKey($profileIds)
            ->pluck('AccountIdentifier', 'ProfileIdentifier');

        $owners = [];
        foreach ($assets as $index => $asset) {
            $account = $asset->account;
            if ($asset->application !== null) {
                $applicationOwner = $applications->get($asset->application);
                $account = $account === null || $account === $applicationOwner ? $applicationOwner : null;
            }
            $owners[$index] = $asset->profile === null || $profiles->get($asset->profile) === $account ? $account : null;
        }

        $active = Account::query()->whereNull('ClosedAt')
            ->whereHas('authenticatable', fn (Builder $identity) => $identity->where('AuthenticatableType', 'Account'))
            ->whereKey(array_unique(array_filter($owners)))->pluck('AccountIdentifier')->flip();

        return array_map(fn (?string $owner): ?string => $owner !== null && $active->has($owner) ? $owner : null, $owners);
    }

    private function matches(object $policy, CdnAssetSelection $asset): bool
    {
        return $policy->Reference === $asset->reference && $policy->Version === $asset->version
            && $policy->Environment === $asset->environment && $policy->Deployment === $asset->deployment
            && $policy->Sha256 === $asset->sha256;
    }

    private function rules(): QueryBuilder
    {
        return DB::connection('AuthConnection')->table('CdnReadPolicies');
    }
}
