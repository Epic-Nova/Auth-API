<?php

namespace App\Services\Identity;

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\AttachmentTarget;
use App\Models\Authentication\EmailIdentity;
use DateTimeInterface;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use JsonException;
use RuntimeException;

final class EmailAddressRegistry
{
    public function __construct(private readonly EmailIdentityNormalizer $normalizer) {}

    public function canonicalKey(string $email): ?string
    {
        try {
            return $this->normalizer->normalize($email)->canonicalIdentityKey;
        } catch (InvalidArgumentException) {
            return null;
        }
    }

    /** @return array{account: string, identity: string, address: string, key: string}|null */
    public function verifiedByKey(string $key): ?array
    {
        $index = EmailIdentity::query()->where('CanonicalIdentityKey', $key)->first();
        if ($index === null || $index->CanonicalIdentityKey !== $key) {
            return null;
        }

        $account = $index->AuthenticatableIdentifier;
        foreach ($this->entries($account) as $entry) {
            if ($entry['identity'] === $index->getKey() && $entry['verified_at'] !== null
                && $this->canonicalKey($entry['email']) === $key) {
                return ['account' => $account, 'identity' => $entry['identity'], 'address' => $entry['email'], 'key' => $key];
            }
        }

        return null;
    }

    public function primaryVerified(string $account): ?string
    {
        $entries = $this->entries($account);
        usort($entries, static fn (array $a, array $b): int => $b['primary'] <=> $a['primary']);
        foreach ($entries as $entry) {
            $key = $this->canonicalKey($entry['email']);
            if ($entry['verified_at'] !== null && $key !== null && EmailIdentity::query()->whereKey($entry['identity'])
                ->where('AuthenticatableIdentifier', $account)->where('CanonicalIdentityKey', $key)->exists()) {
                return $entry['email'];
            }
        }

        return null;
    }

    public function addVerifiedEmail(string $account, string $email, DateTimeInterface $verifiedAt): EmailIdentity
    {
        $key = $this->canonicalKey($email);
        if ($key === null) {
            throw new InvalidArgumentException('A valid Account email is required.');
        }

        return DB::connection('AuthConnection')->transaction(function () use ($account, $email, $key, $verifiedAt): EmailIdentity {
            $active = Account::query()->whereKey($account)->whereNull('ClosedAt')
                ->whereHas('authenticatable', fn (Builder $identity) => $identity->where('AuthenticatableType', 'Account'))
                ->lockForUpdate()->first();
            if ($active?->getKey() !== $account) {
                throw new RuntimeException('An active Account is required.');
            }

            $existing = EmailIdentity::query()->where('CanonicalIdentityKey', $key)->first();
            if ($existing !== null && ($existing->AuthenticatableIdentifier !== $account || $existing->OriginalEmailAddress !== $email)) {
                throw new RuntimeException('The Account email is already in use.');
            }

            $index = $existing ?? new EmailIdentity([
                'AuthenticatableIdentifier' => $account,
                'OriginalEmailAddress' => $email,
                'bIsPrimary' => true,
            ]);
            if ($existing === null) {
                $index->VerifiedAt = $verifiedAt;
                $index->save();
            }

            $entries = array_column($this->entries($account), null, 'identity');
            $entries[$index->getKey()] ??= [
                'identity' => $index->getKey(), 'email' => $email, 'primary' => true, 'verified_at' => $verifiedAt->format(DATE_ATOM),
            ];
            $this->storeEntries($account, array_values($entries));

            return $index;
        });
    }

    /** @param list<array{identity: string,email: string,primary: bool,verified_at: string|null}> $entries */
    public function storeEntries(string $account, array $entries): void
    {
        AttachedData::query()->updateOrCreate([
            'AttachedOnIdentifier' => $account,
            'AttachedOn' => AttachmentTarget::Account->value,
            'AttachedDataType' => AttachableData::ACCOUNT_EMAIL,
        ], [
            'bIsPrimary' => true,
            'AttachedData' => json_encode(['schema_version' => 1, 'email_identities' => $entries], JSON_THROW_ON_ERROR),
        ]);
    }

    /** @return list<array{identity: string,email: string,primary: bool,verified_at: string|null}> */
    private function entries(string $account): array
    {
        $attached = AttachedData::query()->where([
            'AttachedOnIdentifier' => $account,
            'AttachedOn' => AttachmentTarget::Account->value,
            'AttachedDataType' => AttachableData::ACCOUNT_EMAIL,
        ])->value('AttachedData');
        if (! is_string($attached) || strlen($attached) > 131072) {
            return [];
        }

        try {
            $data = json_decode($attached, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return [];
        }

        $entries = $data['email_identities'] ?? null;
        if (($data['schema_version'] ?? null) !== 1 || ! is_array($entries) || ! array_is_list($entries)) {
            return [];
        }

        return array_values(array_filter($entries, static fn (mixed $entry): bool => is_array($entry)
            && is_string($entry['identity'] ?? null) && is_string($entry['email'] ?? null)
            && is_bool($entry['primary'] ?? null) && array_key_exists('verified_at', $entry)
            && ($entry['verified_at'] === null || (is_string($entry['verified_at']) && $entry['verified_at'] !== ''))));
    }
}
