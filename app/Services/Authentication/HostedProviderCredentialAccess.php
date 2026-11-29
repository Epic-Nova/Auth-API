<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\Authenticatable;
use App\Models\Authorisation\BannedAuthenticatable;
use Closure;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use JsonException;
use SensitiveParameter;

final class HostedProviderCredentialAccess
{
    public const string READ_STATUS = 'credential.read-status';

    public const string APPLY_REPLACEMENT = 'credential.apply-replacement';

    private const int LIFETIME_SECONDS = 60;

    public function __construct(
        private readonly HostedProviderWorkloadAccess $workloads,
        private readonly ProviderCredentialAttachments $credentials,
    ) {}

    /** Issue consent inside Auth after the account, enrollment and operation have been authorized. */
    public function grant(
        string $provider,
        string $workloadJti,
        string $purpose,
        string $account,
        string $enrollment,
        ?string $expectedRevision = null,
        #[SensitiveParameter] ?string $replacementDocument = null,
    ): string {
        $this->validateTarget($provider, $purpose, $account, $enrollment);
        $this->validateGrant($purpose, $expectedRevision, $replacementDocument);

        return $this->transaction(function () use ($provider, $workloadJti, $purpose, $account, $enrollment, $expectedRevision, $replacementDocument): string {
            $registration = $this->workloads->lockForInvocation($provider, $workloadJti);
            $attachment = $this->lockEnrollment($account, $enrollment, $registration->AuthenticationProviderIdentifier);
            $revision = null;
            if ($purpose === self::APPLY_REPLACEMENT) {
                $revision = $this->credentials->read($attachment)['revision'] ?? null;
                abort_unless($revision === $expectedRevision, 409);
            }

            $invocation = bin2hex(random_bytes(32));
            $binding = [
                'InvocationDigest' => hash('sha256', $invocation),
                'RegistrationIdentifier' => $registration->RegistrationIdentifier,
                'TokenIdentifier' => $workloadJti,
                'ProviderIdentifier' => $provider,
                'Purpose' => $purpose,
                'AccountIdentifier' => $account,
                'EnrollmentIdentifier' => $enrollment,
                'ExpectedRevision' => $revision,
                'ExpiresAt' => now()->addSeconds(self::LIFETIME_SECONDS)->toDateTimeString(),
            ];
            $this->invocations()->insert($binding + [
                'EncryptedReplacement' => $replacementDocument === null ? null : Crypt::encryptString(json_encode([
                    'binding' => $binding,
                    'document' => $replacementDocument,
                ], JSON_THROW_ON_ERROR)),
            ]);

            return $invocation;
        });
    }

    /** @return array{present: bool, revision: string|null}|array{applied: true} */
    public function consume(
        #[SensitiveParameter] ?string $bearer,
        string $provider,
        string $purpose,
        string $account,
        string $enrollment,
        #[SensitiveParameter] string $invocation,
    ): array {
        $this->validateTarget($provider, $purpose, $account, $enrollment);
        $claims = $this->workloads->authenticate($bearer, $provider);
        abort_unless(preg_match('/\A[a-f0-9]{64}\z/', $invocation) === 1, 403);
        $digest = hash('sha256', $invocation);

        $result = $this->transaction(function () use ($claims, $provider, $purpose, $account, $enrollment, $digest): ?array {
            $registration = $this->workloads->lockForUse($provider, $claims);
            $row = $this->invocations()->where('InvocationDigest', $digest);
            $grant = (clone $row)->where('ExpiresAt', '>', now())->lockForUpdate()->first();
            abort_unless($grant !== null && $grant->RegistrationIdentifier === $registration->RegistrationIdentifier
                && $grant->TokenIdentifier === $claims['jti'] && $grant->ProviderIdentifier === $provider
                && $grant->Purpose === $purpose && $grant->AccountIdentifier === $account
                && $grant->EnrollmentIdentifier === $enrollment, 403);

            $attachment = $this->lockEnrollment($account, $enrollment, $registration->AuthenticationProviderIdentifier);
            abort_if(now()->greaterThanOrEqualTo(Carbon::parse($grant->ExpiresAt)), 403);

            abort_unless($row->delete() === 1, 403);
            if ($purpose === self::READ_STATUS) {
                $revision = $this->credentials->read($attachment)['revision'] ?? null;

                return ['present' => $revision !== null, 'revision' => $revision];
            }

            return $this->credentials->replace($attachment, $grant->ExpectedRevision, $this->openReplacement($grant)) ? ['applied' => true] : null;
        });

        abort_if($result === null, 409);

        return $result;
    }

    public function pruneExpired(): int
    {
        return $this->invocations()->where('ExpiresAt', '<=', now())->delete();
    }

    private function openReplacement(object $grant): string
    {
        abort_unless(is_string($grant->EncryptedReplacement), 503);
        try {
            $replacement = json_decode(Crypt::decryptString($grant->EncryptedReplacement), true, 5, JSON_THROW_ON_ERROR);
        } catch (DecryptException|JsonException) {
            abort(503);
        }

        $binding = (array) $grant;
        unset($binding['EncryptedReplacement']);
        abort_unless(is_array($replacement['binding'] ?? null) && is_string($replacement['document'] ?? null), 503);
        ksort($binding);
        ksort($replacement['binding']);
        abort_unless($replacement['binding'] === $binding, 503);

        return $replacement['document'];
    }

    private function lockEnrollment(string $account, string $enrollment, string $provider): AttachedAuthenticationProvider
    {
        abort_if(BannedAuthenticatable::blocksGlobalAccess($account), 403);
        $identity = Authenticatable::query()->where('AuthenticatableType', 'Account')->lockForUpdate()->find($account);
        abort_unless($identity?->getKey() === $account, 403);
        $accountRecord = Account::query()->whereNull('ClosedAt')->lockForUpdate()->find($account);
        abort_unless($accountRecord?->getKey() === $account, 403);

        $attachment = $accountRecord->attachedAuthenticationProviders()
            ->where('AuthenticationProviderIdentifier', $provider)->where('ProviderState', 'Verified')
            ->lockForUpdate()->find($enrollment);
        abort_unless($attachment?->getKey() === $enrollment && $attachment->AuthenticatableIdentifier === $account
            && $attachment->AuthenticationProviderIdentifier === $provider, 403);

        return $attachment;
    }

    private function validateTarget(string $provider, string $purpose, string $account, string $enrollment): void
    {
        abort_unless(preg_match('/\Acom\.epicnova\.authentication_provider\.[a-z][a-z0-9-]{0,39}\z/', $provider) === 1
            && in_array($purpose, [self::READ_STATUS, self::APPLY_REPLACEMENT], true)
            && Str::isUuid($account) && Str::isUlid($enrollment), 403);
    }

    private function validateGrant(string $purpose, ?string $expectedRevision, #[SensitiveParameter] ?string $replacementDocument): void
    {
        if ($purpose === self::READ_STATUS) {
            abort_unless($expectedRevision === null && $replacementDocument === null, 403);

            return;
        }

        abort_unless(($expectedRevision === null || preg_match('/\A[a-f0-9]{32}\z/', $expectedRevision) === 1)
            && $replacementDocument !== null && strlen($replacementDocument) <= 1024
            && is_object(json_decode($replacementDocument, false, 8)), 403);
    }

    private function invocations(): Builder
    {
        return DB::connection('AuthConnection')->table('HostedProviderCredentialInvocations');
    }

    /**
     * @template TResult
     *
     * @param  Closure(): TResult  $action
     * @return TResult
     */
    private function transaction(Closure $action): mixed
    {
        return DB::connection('RestrictionsConnection')->transaction(
            fn () => DB::connection('AuthConnection')->transaction($action),
        );
    }
}
