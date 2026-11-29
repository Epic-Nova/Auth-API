<?php

namespace App\Services\Authentication;

use App\Models\Authentication\TemporarilyAttachedData;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Crypt;
use JsonException;
use SensitiveParameter;

final class AccountSettingsTickets
{
    public const string ACCESS = 'auth.credential.account-settings-access-v1';

    public const string DEVICE_APPROVAL = 'auth.credential.device-approval-browser-v1';

    public const string ENROLLMENT = 'auth.credential.account-settings-enrollment-v1';

    public const string TOKEN_PATTERN = '/\A[A-Za-z0-9_-]{43}\z/';

    public function newToken(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    public function store(string $type, string $account, string $token, int $expires, #[SensitiveParameter] array $state): void
    {
        $digest = hash('sha256', $token);
        $ticket = new TemporarilyAttachedData;
        $ticket->forceFill([
            'AttachedOn' => 'Account',
            'AttachedOnIdentifier' => $account,
            'AttachedDataType' => $type,
            'AuthenticationChallengeHash' => $digest,
            'TemporarilyAttachedData' => $this->seal($type, $account, $digest, $expires, $state),
            'ExpiresAt' => now()->setTimestamp($expires),
            'CreatedAt' => now(),
        ])->save();
    }

    public function read(string $type, #[SensitiveParameter] string $token, ?string $account = null, bool $lock = false): ?TemporarilyAttachedData
    {
        if (preg_match(self::TOKEN_PATTERN, $token) !== 1) {
            return null;
        }

        return $this->rows($type)->where('AuthenticationChallengeHash', hash('sha256', $token))
            ->when($account !== null, fn (Builder $query) => $query->where('AttachedOnIdentifier', $account))
            ->when($lock, fn (Builder $query) => $query->lockForUpdate())->where('ExpiresAt', '>', now())->first();
    }

    public function state(TemporarilyAttachedData $ticket): ?array
    {
        try {
            $payload = json_decode(Crypt::decryptString($ticket->TemporarilyAttachedData), true, 12, JSON_THROW_ON_ERROR);
        } catch (DecryptException|JsonException) {
            return null;
        }

        if (($payload['type'] ?? null) !== $ticket->AttachedDataType
            || ($payload['account'] ?? null) !== $ticket->AttachedOnIdentifier
            || ($payload['digest'] ?? null) !== $ticket->AuthenticationChallengeHash
            || ($payload['expires'] ?? null) !== $ticket->ExpiresAt?->getTimestamp()
            || ! is_array($payload['state'] ?? null)) {
            return null;
        }

        return $payload['state'];
    }

    public function update(TemporarilyAttachedData $ticket, #[SensitiveParameter] array $state): void
    {
        $ticket->update(['TemporarilyAttachedData' => $this->seal(
            $ticket->AttachedDataType, $ticket->AttachedOnIdentifier, $ticket->AuthenticationChallengeHash,
            $ticket->ExpiresAt->getTimestamp(), $state,
        )]);
    }

    public function deleteEnrollments(string $account): void
    {
        $this->rows(self::ENROLLMENT)->where('AttachedOnIdentifier', $account)->delete();
    }

    public function prune(): int
    {
        return $this->rows(self::ACCESS)->where('ExpiresAt', '<=', now())->delete()
            + $this->rows(self::DEVICE_APPROVAL)->where('ExpiresAt', '<=', now())->delete()
            + $this->rows(self::ENROLLMENT)->where('ExpiresAt', '<=', now())->delete();
    }

    private function rows(string $type): Builder
    {
        return TemporarilyAttachedData::query()->where('AttachedDataType', $type)->where('AttachedOn', 'Account');
    }

    private function seal(string $type, string $account, string $digest, int $expires, #[SensitiveParameter] array $state): string
    {
        return Crypt::encryptString(json_encode([
            'type' => $type, 'account' => $account, 'digest' => $digest, 'expires' => $expires, 'state' => $state,
        ], JSON_THROW_ON_ERROR));
    }
}
