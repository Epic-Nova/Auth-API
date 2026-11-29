<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\AttachmentTarget;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use JsonException;
use RuntimeException;
use SensitiveParameter;

final class ProviderCredentialAttachments
{
    private const int MAX_PROVIDERS = 16;

    private const int MAX_DOCUMENT_BYTES = 1024;

    /** @return array{revision: string, document: string}|null */
    public function read(AttachedAuthenticationProvider $enrollment): ?array
    {
        return $this->unpack($this->rows($enrollment->AuthenticatableIdentifier)->first())[$enrollment->getKey()] ?? null;
    }

    public function replace(
        AttachedAuthenticationProvider $enrollment,
        ?string $expectedRevision,
        #[SensitiveParameter] string $document,
    ): bool {
        $this->validateDocument($document);

        return DB::connection('AuthConnection')->transaction(function () use ($enrollment, $expectedRevision, $document): bool {
            $account = $enrollment->AuthenticatableIdentifier;
            $identifier = $enrollment->getKey();
            if (! Str::isUuid($account) || ! Str::isUlid($identifier)
                || Account::query()->whereNull('ClosedAt')->lockForUpdate()->find($account) === null) {
                return false;
            }

            $currentEnrollment = AttachedAuthenticationProvider::query()->where('AuthenticatableIdentifier', $account)
                ->where('ProviderState', 'Verified')->lockForUpdate()->find($identifier);
            if ($currentEnrollment === null || $currentEnrollment->AuthenticationProviderIdentifier !== $enrollment->AuthenticationProviderIdentifier) {
                return false;
            }

            $row = $this->rows($account)->lockForUpdate()->first();
            $entries = $this->unpack($row);
            if (($entries[$identifier]['revision'] ?? null) !== $expectedRevision
                || (! isset($entries[$identifier]) && count($entries) >= self::MAX_PROVIDERS)) {
                return false;
            }

            $entries[$identifier] = ['revision' => bin2hex(random_bytes(16)), 'document' => $document];
            $sealed = Crypt::encryptString(json_encode(['account' => $account, 'credentials' => $entries], JSON_THROW_ON_ERROR));

            if ($row === null) {
                AttachedData::query()->create($this->identity($account) + ['AttachedData' => $sealed, 'bIsPrimary' => true]);
            } else {
                $row->update(['AttachedData' => $sealed]);
            }

            return true;
        });
    }

    public function removeEnrollment(AttachedAuthenticationProvider $enrollment, string $revision): bool
    {
        return DB::connection('AuthConnection')->transaction(function () use ($enrollment, $revision): bool {
            $account = $enrollment->AuthenticatableIdentifier;
            if (! Str::isUuid($account) || Account::query()->whereNull('ClosedAt')->lockForUpdate()->find($account) === null) {
                return false;
            }

            $current = AttachedAuthenticationProvider::query()->where('AuthenticatableIdentifier', $account)
                ->where('ProviderState', 'Verified')->lockForUpdate()->find($enrollment->getKey());
            $row = $this->rows($account)->lockForUpdate()->first();
            $entries = $this->unpack($row);
            if ($current === null || $current->AuthenticationProviderIdentifier !== $enrollment->AuthenticationProviderIdentifier
                || $current->bIsPrimary || ($entries[$current->getKey()]['revision'] ?? null) !== $revision) {
                return false;
            }

            unset($entries[$current->getKey()]);
            $row->update(['AttachedData' => Crypt::encryptString(json_encode(['account' => $account, 'credentials' => $entries], JSON_THROW_ON_ERROR))]);
            $current->delete();

            return true;
        });
    }

    /** @return array<string, array{revision: string, document: string}> */
    private function unpack(?AttachedData $row): array
    {
        if ($row === null) {
            return [];
        }

        if (! is_string($row->AttachedData) || strlen($row->AttachedData) > 65536) {
            throw new RuntimeException('Invalid provider credential attachment.');
        }

        try {
            $payload = json_decode(Crypt::decryptString($row->AttachedData), true, 12, JSON_THROW_ON_ERROR);
        } catch (DecryptException|JsonException) {
            throw new ProviderVerificationUnavailable('Credential attachment could not be opened.');
        }
        $entries = $payload['credentials'] ?? null;
        if (($payload['account'] ?? null) !== $row->AttachedOnIdentifier || ! is_array($entries) || count($entries) > self::MAX_PROVIDERS) {
            throw new RuntimeException('Invalid provider credential attachment.');
        }

        foreach ($entries as $enrollment => $entry) {
            if (! is_string($enrollment) || ! Str::isUlid($enrollment) || ! is_array($entry)
                || ! is_string($entry['revision'] ?? null) || preg_match('/\A[a-f0-9]{32}\z/', $entry['revision']) !== 1
                || ! is_string($entry['document'] ?? null)) {
                throw new RuntimeException('Invalid provider credential attachment.');
            }
            $this->validateDocument($entry['document']);
        }

        return $entries;
    }

    private function validateDocument(#[SensitiveParameter] string $document): void
    {
        if (strlen($document) > self::MAX_DOCUMENT_BYTES || ! is_object(json_decode($document, false, 8))) {
            throw new RuntimeException('Invalid provider credential document.');
        }
    }

    private function rows(string $account): Builder
    {
        return AttachedData::query()->where($this->identity($account));
    }

    private function identity(string $account): array
    {
        return [
            'AttachedOnIdentifier' => $account,
            'AttachedOn' => AttachmentTarget::Account->value,
            'AttachedDataType' => AttachableData::PROVIDER_CREDENTIALS,
        ];
    }
}
