<?php

namespace App\Services;

use App\Models\Authentication\Account;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Models\Authorisation\Shard;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

final class NetworkApplicationOwnership
{
    public const string PLATFORM_ADMIN = 'com.epicnova.roles.admin';

    public const string ROLE = 'com.epicnova.roles.network-administrator';

    public function verifiedPlatformAdmin(array $payload): ?Account
    {
        return $this->verifiedAccountWithRole($payload, self::PLATFORM_ADMIN);
    }

    public function canManageServerProfiles(array $payload): bool
    {
        return $this->verifiedPlatformAdmin($payload) !== null || $this->verifiedOwner($payload) !== null;
    }

    public function verifiedOwner(array $payload): ?Account
    {
        return $this->verifiedAccountWithRole($payload, self::ROLE);
    }

    public function verifiedAccountWithRole(array $payload, string $role): ?Account
    {
        if (! is_string($payload['jti'] ?? null) || $payload['jti'] === ''
            || ($payload['token_use'] ?? null) === IssuedToken::WORKLOAD_USE || isset($payload['grant_type'])
            || ! is_array($payload['Roles'] ?? null) || ! in_array($role, $payload['Roles'], true)
            || ! is_array($payload['sub'] ?? null) || ! array_is_list($payload['sub'])) {
            return null;
        }

        $authenticatable = $this->subject($payload['sub'], 'authenticatable_id:');
        $account = $this->subject($payload['sub'], 'account_id:');

        return $authenticatable !== null && $authenticatable === $account ? $this->eligibleOwner($account, role: $role) : null;
    }

    /**
     * @return array{data: list<array{application_id: string, shard_id: string|null, shard_active: bool|null}>, total: int}
     */
    public function page(Account $account, int $page, int $perPage): array
    {
        $applications = Authenticatable::query()->where('AuthenticatableType', 'Application')
            ->where('ApplicationOwnerAccountIdentifier', $account->getKey())
            ->orderBy('AuthenticatableIdentifier')
            ->paginate($perPage, ['AuthenticatableIdentifier'], 'page', $page);
        $ids = $applications->getCollection()->modelKeys();
        $shards = Shard::query()->whereIn('ServerAuthenticatableIdentifier', $ids)
            ->get(['ServerAuthenticatableIdentifier', 'ShardIdentifier', 'bIsActive'])
            ->keyBy('ServerAuthenticatableIdentifier');

        return [
            'data' => array_map(static function (string $id) use ($shards): array {
                $shard = $shards->get($id);

                return ['application_id' => $id, 'shard_id' => $shard?->ShardIdentifier, 'shard_active' => $shard?->bIsActive];
            }, $ids),
            'total' => $applications->total(),
        ];
    }

    public function bind(string $applicationIdentifier, string $ownerIdentifier): bool
    {
        return DB::connection('AuthConnection')->transaction(function () use ($applicationIdentifier, $ownerIdentifier): bool {
            $owner = $this->eligibleOwner($ownerIdentifier, lock: true);
            if ($owner === null) {
                return false;
            }

            $application = Authenticatable::query()->where('AuthenticatableType', 'Application')
                ->lockForUpdate()->find($applicationIdentifier);
            if ($application === null || $application->getKey() !== $applicationIdentifier) {
                return false;
            }
            if ($application->ApplicationOwnerAccountIdentifier === $ownerIdentifier) {
                return true;
            }
            if ($application->ApplicationOwnerAccountIdentifier !== null) {
                return false;
            }

            return $application->forceFill(['ApplicationOwnerAccountIdentifier' => $ownerIdentifier])->save();
        });
    }

    private function eligibleOwner(string $identifier, bool $lock = false, string $role = self::ROLE): ?Account
    {
        $account = Account::query()->whereNull('ClosedAt')
            ->whereHas('authenticatable', fn (Builder $query) => $query->where('AuthenticatableType', 'Account'))
            ->when($lock, fn (Builder $query) => $query->lockForUpdate())->find($identifier);
        if ($account === null || $account->getKey() !== $identifier) {
            return null;
        }

        return $account->authenticatable?->roles()->where('Roles.RoleIdentifier', $role)->exists() ? $account : null;
    }

    private function subject(array $subjects, string $prefix): ?string
    {
        $matching = array_values(array_filter(
            $subjects, static fn (mixed $subject): bool => is_string($subject) && str_starts_with($subject, $prefix),
        ));
        if (count($matching) !== 1) {
            return null;
        }

        $id = substr($matching[0], strlen($prefix));

        return Str::isUuid($id) ? $id : null;
    }
}
