<?php

namespace App\Services\Authentication;

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\TemporarilyAttachedData;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Str;
use InvalidArgumentException;
use JsonException;
use SensitiveParameter;

final class ChallengeProgressStore
{
    public const int LIFETIME_SECONDS = 900;

    public static function isPersistentStep(mixed $step): bool
    {
        return in_array($step, ['totp', LoginProfileSelection::STEP], true);
    }

    /** @param array<string, mixed> $state */
    public function put(string $challengeId, #[SensitiveParameter] array $state): void
    {
        $hash = $this->hash($challengeId);
        $account = $state['authenticatable_identifier'] ?? null;
        $expiresAt = $state['expires_at'] ?? null;
        $now = now();

        if ($hash === null || ! is_string($account) || ! Str::isUuid($account)
            || ! self::isPersistentStep($state['step_id'] ?? null) || ! is_int($expiresAt)
            || $expiresAt <= $now->getTimestamp()
            || $expiresAt > $now->getTimestamp() + self::LIFETIME_SECONDS) {
            throw new InvalidArgumentException('Invalid second-factor challenge state.');
        }

        $payload = json_encode(['challenge' => $hash, 'state' => $state], JSON_THROW_ON_ERROR);
        if (strlen($payload) > 8192) {
            throw new InvalidArgumentException('Second-factor challenge state exceeds the storage limit.');
        }

        $this->rows()->upsert([[
            'TemporarilyAttachedDataIdentifier' => (string) Str::ulid(),
            'AttachedOnIdentifier' => $account,
            'AttachedOn' => 'Authenticatable',
            'AttachedDataType' => AttachableData::LOGIN_PROGRESS,
            'AuthenticationChallengeHash' => $hash,
            'TemporarilyAttachedData' => Crypt::encryptString($payload),
            'ExpiresAt' => $now->copy()->setTimestamp($expiresAt),
            'CreatedAt' => $now,
        ]], ['AttachedDataType', 'AuthenticationChallengeHash'], ['TemporarilyAttachedData']);
    }

    /** @return array<string, mixed>|null */
    public function get(string $challengeId): ?array
    {
        $hash = $this->hash($challengeId);
        if ($hash === null) {
            return null;
        }

        $query = $this->rows()->where('AuthenticationChallengeHash', $hash);
        $row = (clone $query)->first();
        if ($row === null) {
            return null;
        }

        $now = now();
        if ($row->ExpiresAt === null || $row->ExpiresAt->lessThanOrEqualTo($now)) {
            $query->where(fn (Builder $expiry) => $expiry->whereNull('ExpiresAt')->orWhere('ExpiresAt', '<=', $now))->delete();

            return null;
        }

        try {
            $payload = json_decode(Crypt::decryptString($row->TemporarilyAttachedData), true, 16, JSON_THROW_ON_ERROR);
        } catch (DecryptException|JsonException) {
            return null;
        }

        $state = $payload['state'] ?? null;
        if (($payload['challenge'] ?? null) !== $hash || ! is_array($state)
            || ! self::isPersistentStep($state['step_id'] ?? null)
            || ($state['authenticatable_identifier'] ?? null) !== $row->AttachedOnIdentifier
            || ($state['expires_at'] ?? null) !== $row->ExpiresAt->getTimestamp()) {
            return null;
        }

        return $state;
    }

    public function forget(string $challengeId): void
    {
        $hash = $this->hash($challengeId);
        if ($hash !== null) {
            $this->rows()->where('AuthenticationChallengeHash', $hash)->delete();
        }
    }

    public function prune(): int
    {
        return $this->rows()->where('ExpiresAt', '<=', now())->delete();
    }

    /** @return Builder<TemporarilyAttachedData> */
    private function rows(): Builder
    {
        return TemporarilyAttachedData::query()
            ->withoutGlobalScope(TemporarilyAttachedData::HIDE_LOGIN_PROGRESS)
            ->where('AttachedDataType', AttachableData::LOGIN_PROGRESS)
            ->whereNotNull('AuthenticationChallengeHash');
    }

    private function hash(string $challengeId): ?string
    {
        return preg_match('/\A[A-Za-z0-9_-]{43}\z/', $challengeId) === 1 ? hash('sha256', $challengeId) : null;
    }
}
