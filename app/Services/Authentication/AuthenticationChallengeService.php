<?php

namespace App\Services\Authentication;

use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Profile;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Services\Identity\EmailAddressRegistry;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use RuntimeException;

class AuthenticationChallengeService
{
    private const string PasswordProvider = ProviderVerificationClient::PASSWORD;

    private const string TotpProvider = ProviderVerificationClient::TOTP;

    public function __construct(
        private EmailAddressRegistry $emails,
        private ProviderVerificationClient $verifier,
        private LoginFactorPolicy $factors,
        private ChallengeProgressStore $progress,
        private ProviderCredentialAttachments $credentials,
        private LoginProfileSelection $profiles,
    ) {}

    public static function requiresCredentialChallenge(string $provider): bool
    {
        return in_array(strtolower($provider), [self::PasswordProvider, self::TotpProvider], true);
    }

    /** @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    public function start(
        ?string $providerId,
        string $identifier,
        string $clientId,
        ?string $ipAddress,
        ?string $userAgent,
        ?string $oauthGrantRequestId = null,
    ): array {
        if (! (bool) config('authentication-providers.experience.sign_in.enabled', true)) {
            return $this->failure(403, 'auth.sign_in_disabled');
        }

        $client = OAuthClient::query()->find($clientId);
        if (! $client || ! $client->IsActive || $client->isSyntheticProbe()) {
            return $this->failure(401, 'auth.invalid_client');
        }

        $providers = $this->primaryProviders();
        if ($providerId === null) {
            return $this->result(200, [
                'status' => 'select_provider',
                'providers' => array_values($providers),
            ]);
        }
        if (! isset($providers[$providerId])) {
            return $this->failure(422, 'auth.step_not_available');
        }
        $step = $this->stepContract($providerId, 'password');
        if ($step === null) {
            return $this->failure(503, 'auth.provider_unavailable');
        }

        $authenticatable = $this->resolveAuthenticatable($identifier);
        $passwordAttachment = $authenticatable
            ? $this->resolveAttachment($authenticatable->AuthenticatableIdentifier, self::PasswordProvider)
            : null;

        $challengeId = $this->randomToken();
        $submissionNonce = $this->randomToken();
        $expiresIn = max(1, min(900, (int) config('authentication-providers.security.challenge.expires_in_seconds', 900)));
        $state = [
            'provider_id' => $providerId,
            'subject_hash' => $this->subjectHash($identifier),
            'oauth_grant_request_id' => $oauthGrantRequestId,
            'authenticatable_identifier' => $authenticatable?->AuthenticatableIdentifier,
            'password_attachment_id' => $passwordAttachment?->AttachedAuthenticationProviderIdentifier,
            'client_id' => $clientId,
            'ip_hash' => $this->bindingHash($ipAddress ?? ''),
            'user_agent_hash' => $this->bindingHash($userAgent ?? ''),
            'step_id' => 'password',
            'submission_nonce_hash' => hash('sha256', $submissionNonce),
            'attempts' => 0,
            'expires_at' => now()->addSeconds($expiresIn)->getTimestamp(),
        ];

        Cache::put($this->challengeKey($challengeId), $state, $expiresIn);
        $this->audit('challenge_started', $state, 'pending');

        return $this->result(201, [
            'challenge_id' => $challengeId,
            'provider_id' => $providerId,
            'step' => $step,
            'submission_nonce' => $submissionNonce,
            'expires_in' => $expiresIn,
        ]);
    }

    /** @param array<string, mixed> $fields @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    public function submit(
        string $challengeId,
        string $stepId,
        string $clientId,
        #[\SensitiveParameter] string $submissionNonce,
        #[\SensitiveParameter] array $fields,
        ?string $ipAddress,
        ?string $userAgent,
        ?string $providerId = null,
    ): array {
        if ($this->currentChallenge($challengeId) === null) {
            return Cache::has($this->consumedKey($challengeId))
                ? $this->failure(409, 'auth.challenge_consumed')
                : $this->failure(410, 'auth.challenge_expired');
        }

        try {
            return Cache::lock($this->challengeLockKey($challengeId), 10)->block(1, function () use (
                $challengeId,
                $stepId,
                $clientId,
                $submissionNonce,
                $fields,
                $ipAddress,
                $userAgent,
                $providerId,
            ): array {
                $state = $this->currentChallenge($challengeId);
                if (! is_array($state)) {
                    return $this->failure(409, 'auth.challenge_consumed');
                }

                if (! $this->bindingMatches($state, $clientId, $ipAddress, $userAgent)) {
                    $this->consumeChallenge($challengeId, $state, 'binding_mismatch');

                    return $this->failure(400, 'auth.challenge_mismatch');
                }

                $stageProvider = $stepId === 'totp' ? self::TotpProvider : $state['provider_id'];
                if (($state['step_id'] ?? null) !== $stepId || ($providerId !== null && $providerId !== $stageProvider)) {
                    return $this->failure(409, 'auth.step_not_available');
                }

                if (! hash_equals((string) ($state['submission_nonce_hash'] ?? ''), hash('sha256', $submissionNonce))) {
                    return $this->failure(409, 'auth.challenge_mismatch');
                }

                $rateLimitKey = $this->rateLimitKey($state, $ipAddress);
                $maximumAttempts = (int) config('authentication-providers.security.challenge.maximum_attempts', 5);
                $rateLimitAttempts = (int) config('authentication-providers.security.rate_limit.attempts', 5);
                $rateLimitWindow = (int) config('authentication-providers.security.rate_limit.window_seconds', 60);
                // Reserve before contacting the provider so parallel challenges share the budget.
                if (RateLimiter::hit($rateLimitKey, $rateLimitWindow) > $rateLimitAttempts) {
                    RateLimiter::decrement($rateLimitKey, $rateLimitWindow);

                    return $this->result(429, [
                        'error' => ['code' => 'auth.rate_limited', 'message' => 'Authentication could not be completed.'],
                    ], ['Retry-After' => (string) RateLimiter::availableIn($rateLimitKey)]);
                }

                $rateLimitExpiresAt = now()->timestamp + RateLimiter::availableIn($rateLimitKey);
                $nextNonce = $this->randomToken();
                $state['submission_nonce_hash'] = hash('sha256', $nextNonce);
                $state['attempts'] = ((int) ($state['attempts'] ?? 0)) + 1;

                try {
                    $decision = match ($stepId) {
                        'password' => $this->submitPassword($challengeId, $state, $fields, $nextNonce, $maximumAttempts),
                        'totp' => $this->submitTotp($challengeId, $state, $fields, $nextNonce, $maximumAttempts),
                        LoginProfileSelection::STEP => $this->submitProfile($challengeId, $state, $fields, $nextNonce, $maximumAttempts),
                        default => $this->failure(409, 'auth.step_not_available'),
                    };
                } catch (ProviderVerificationUnavailable) {
                    if (now()->timestamp + 1 < $rateLimitExpiresAt) {
                        RateLimiter::decrement($rateLimitKey, $rateLimitWindow);
                    }

                    return $this->result(503, [
                        'error' => ['code' => 'auth.provider_unavailable', 'message' => 'Authentication could not be completed.'],
                    ], ['Retry-After' => '1']);
                }

                return $decision;
            });
        } catch (LockTimeoutException) {
            return $this->failure(409, 'auth.challenge_mismatch');
        }
    }

    /** @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    public function exchange(
        string $code,
        string $clientId,
        string $clientSecret,
        bool $includePortalAccess = false,
        bool $includeAccountAccess = false,
        bool $includeNativeDeviceApproval = false,
        ?string $oauthGrantRequestId = null,
    ): array {
        $client = OAuthClient::query()->find($clientId);
        if (! $client || ! $client->IsActive || $client->isSyntheticProbe() || ! Hash::check($clientSecret, $client->ClientSecretHash)) {
            return $this->result(401, [
                'error' => ['code' => 'auth.invalid_client', 'message' => 'Client authentication failed.'],
            ], ['WWW-Authenticate' => 'Basic realm="oauth"']);
        }

        $portalAccess = app(PortalAccountAccess::class);
        $includePortalAccess = $includePortalAccess && $portalAccess->allows($client);
        $accountAccess = app(AccountSettingsAccess::class);
        $nativeApproval = app(NativeDeviceApprovalAccess::class);
        $includeNativeDeviceApproval = $includeNativeDeviceApproval && $nativeApproval->allows($client);
        $codeHash = hash('sha256', $code);

        try {
            return Cache::lock($this->codeLockKey($codeHash), 5)->block(1, function () use (
                $codeHash, $client, $portalAccess, $includePortalAccess, $accountAccess, $includeAccountAccess, $nativeApproval, $includeNativeDeviceApproval, $oauthGrantRequestId,
            ): array {
                $authorization = Cache::get($this->codeKey($codeHash));
                if (! is_array($authorization)
                    || ($authorization['oauth_grant_request_id'] ?? null) !== $oauthGrantRequestId
                    || ! hash_equals((string) ($authorization['client_id'] ?? ''), $client->OAuthClientIdentifier)
                    || (int) ($authorization['expires_at'] ?? 0) <= now()->getTimestamp()
                    || ! is_string($authorization['authenticatable_identifier'] ?? null)) {
                    return $this->failure(400, 'auth.invalid_authorization_code');
                }

                Cache::forget($this->codeKey($codeHash));
                $authenticatable = $this->activeAccount($authorization['authenticatable_identifier']);
                if (! $authenticatable || ! $this->credentialIsCurrent($authorization) || ! $this->secondFactorIsCurrent($authorization)) {
                    return $this->failure(400, 'auth.invalid_authorization_code');
                }

                $accountId = $authenticatable->getKey();
                $profileId = $authorization['profile_id'] ?? null;
                $profile = $profileId === null ? null : $this->profiles->find($accountId, $profileId);
                if ($profileId === null ? $this->profiles->hasEligibleProfiles($accountId) : $profile === null) {
                    return $this->failure(400, 'auth.invalid_authorization_code');
                }
                $identity = $this->identityPayload($authenticatable, $profile);
                if ($identity === null) {
                    return $this->failure(400, 'auth.invalid_authorization_code');
                }

                Log::info('Authentication authorization code exchanged.', [
                    'event' => 'authorization_code_exchanged',
                    'client_id' => $client->OAuthClientIdentifier,
                    'subject_hash' => hash('sha256', $authenticatable->AuthenticatableIdentifier),
                ]);

                // Consent authentication cannot create or renew an ordinary session.
                if ($oauthGrantRequestId !== null) {
                    if (! $includePortalAccess || $includeAccountAccess || $includeNativeDeviceApproval) {
                        return $this->failure(400, 'auth.invalid_authorization_code');
                    }

                    return $this->result(200, [
                        'response_mode' => 'identity_only',
                        'identity' => $identity,
                        'portal_access' => $portalAccess->issue($authenticatable, $client, $profile, $oauthGrantRequestId),
                    ]);
                }

                $grant = [];
                if ($includeAccountAccess && ! $portalAccess->allows($client)
                    && $client->getKey() === config('services.novaverse_registration_client')) {
                    $team = NovaVerseTeam::issue($client, $accountId);
                    if ($team !== null) {
                        $grant['team_ticket'] = $team;
                    }
                }
                if ($includeAccountAccess && $accountAccess->allows($client)) {
                    try {
                        $grant['account_access'] = $accountAccess->issue($accountId, $client, $authorization['password_attachment_id'], $authorization['password_credential_revision']);
                        if ($nativeApproval->allows($client)) {
                            $grant['native_device_session'] = $accountAccess->issueDeviceProof(
                                $accountId, $client, $authorization['password_attachment_id'], $authorization['password_credential_revision'],
                            );
                        }
                    } catch (RuntimeException) {
                        Log::warning('Account settings access was unavailable during authorization code exchange.', ['client_id' => $client->getKey()]);
                    }
                }
                if ($includeNativeDeviceApproval) {
                    try {
                        $grant['native_device_approval'] = $nativeApproval->issue($authenticatable, $client, $profile);
                    } catch (RuntimeException) {
                        Log::warning('Native device approval was unavailable during authorization code exchange.', ['client_id' => $client->getKey()]);
                    }
                }

                if ($includePortalAccess) {
                    $grant['portal_access'] = $portalAccess->issue($authenticatable, $client, $profile);
                    $refresh = $this->randomToken();
                    $expires = now()->addHours(8);
                    $authorization['expires_at'] = $expires->timestamp;
                    $authorization['settings_requested'] = $includeAccountAccess;
                    Cache::put($this->portalRefreshKey($refresh), $authorization, $expires);
                    $grant['portal_refresh'] = ['refresh_token' => $refresh, 'expires_in' => 28800];
                }

                return $this->result(200, [
                    'response_mode' => 'identity_only',
                    'identity' => $identity,
                ] + $grant);
            });
        } catch (LockTimeoutException|\LogicException) {
            return $this->failure(400, 'auth.invalid_authorization_code');
        }
    }

    /** @param array<string, mixed> $state @param array<string, mixed> $fields @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    private function submitPassword(string $challengeId, array $state, #[\SensitiveParameter] array $fields, string $nextNonce, int $maximumAttempts): array
    {
        if (! $this->factors->isPrimary($state['provider_id'])) {
            throw new ProviderVerificationUnavailable('Primary provider is unavailable.');
        }

        $attachmentId = $state['password_attachment_id'] ?? null;
        $subject = $state['authenticatable_identifier'] ?? null;
        $attachment = $this->findAttachment($attachmentId, $subject, self::PasswordProvider);
        $credential = $attachment === null ? null : $this->credentials->read($attachment);
        $decision = $this->verifier->verifyCredential(self::PasswordProvider, $credential['document'] ?? null, $fields);
        if ($this->remainingLifetime($state) === 0) {
            return $this->failure(410, 'auth.challenge_expired');
        }

        $state['password_credential_revision'] = $credential['revision'] ?? null;
        if (! $decision['verified'] || $decision['replacement_document'] !== null || ! $this->credentialIsCurrent($state)) {
            return $this->failedAttempt($challengeId, $state, $nextNonce, $maximumAttempts, 'auth.invalid_credentials');
        }

        $requiredFactor = $this->enrolledSecondFactor($subject);
        if ($requiredFactor !== null) {
            if (! $this->factors->canFollow($state['provider_id'], self::TotpProvider)) {
                throw new ProviderVerificationUnavailable('No compatible enrolled second factor.');
            }
            $state['totp_attachment_id'] = $requiredFactor;
            $step = $this->stepContract(self::TotpProvider, 'totp');
            if ($step === null) {
                throw new ProviderVerificationUnavailable('TOTP contract unavailable.');
            }
            $state['step_id'] = 'totp';
            $state['attempts'] = 0;
            $this->storeChallenge($challengeId, $state);
            $this->audit('challenge_step_completed', $state, 'password_verified');

            return $this->result(200, [
                'challenge_id' => $challengeId,
                'status' => 'pending',
                'provider_id' => self::TotpProvider,
                'providers' => [['id' => self::TotpProvider, 'steps' => [$step]]],
                'step' => $step,
                'submission_nonce' => $nextNonce,
                'expires_in' => $this->remainingLifetime($state),
            ]);
        }

        return $this->advanceAfterFactors($challengeId, $state, $nextNonce);
    }

    /** @param array<string, mixed> $state @param array<string, mixed> $fields @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    private function submitTotp(string $challengeId, array $state, #[\SensitiveParameter] array $fields, string $nextNonce, int $maximumAttempts): array
    {
        if (! $this->factors->canFollow($state['provider_id'], self::TotpProvider)) {
            throw new ProviderVerificationUnavailable('No compatible enrolled second factor.');
        }
        if (! $this->credentialIsCurrent($state)) {
            $this->consumeChallenge($challengeId, $state, 'credential_changed');

            return $this->failure(401, 'auth.invalid_credentials');
        }

        $verified = $this->submitStatefulFactor($state, self::TotpProvider, $fields);
        if ($this->remainingLifetime($state) === 0) {
            return $this->failure(410, 'auth.challenge_expired');
        }
        if (! $verified) {
            return $this->failedAttempt($challengeId, $state, $nextNonce, $maximumAttempts, 'auth.invalid_code');
        }

        $state['totp_verified'] = true;

        return $this->advanceAfterFactors($challengeId, $state, $nextNonce);
    }

    private function submitStatefulFactor(array $state, string $provider, #[\SensitiveParameter] array $fields): bool
    {
        $attachment = $this->findAttachment($state['totp_attachment_id'] ?? null, $state['authenticatable_identifier'] ?? null, $provider);
        $credential = $attachment === null ? null : $this->credentials->read($attachment);
        if ($credential === null) {
            return false;
        }

        $decision = $this->verifier->verifyCredential($provider, $credential['document'], $fields);

        return $decision['verified'] && $decision['replacement_document'] !== null
            && $this->remainingLifetime($state) > 0
            && $this->credentials->replace($attachment, $credential['revision'], $decision['replacement_document']);
    }

    /** @param array<string, mixed> $state @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    private function advanceAfterFactors(string $challengeId, array $state, string $nextNonce): array
    {
        $failure = $this->validateVerifiedChallenge($challengeId, $state);
        if ($failure !== null) {
            return $failure;
        }

        $step = $this->profiles->step($state['authenticatable_identifier']);
        if ($step === null) {
            return $this->completeChallenge($challengeId, $state);
        }

        $state['step_id'] = LoginProfileSelection::STEP;
        $state['attempts'] = 0;
        $this->storeChallenge($challengeId, $state);
        $this->audit('challenge_step_completed', $state, 'factors_verified');

        return $this->result(200, $this->profileSelectionBody($challengeId, $state, $nextNonce, $step));
    }

    /** @param array<string, mixed> $state @param array<string, mixed> $fields @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    private function submitProfile(string $challengeId, array $state, array $fields, string $nextNonce, int $maximumAttempts): array
    {
        $failure = $this->validateVerifiedChallenge($challengeId, $state);
        if ($failure !== null) {
            return $failure;
        }

        $accountId = $state['authenticatable_identifier'];
        $profile = $this->profiles->find($accountId, $fields[LoginProfileSelection::FIELD] ?? null);
        if ($profile !== null) {
            $state['profile_id'] = $profile->getKey();

            return $this->completeChallenge($challengeId, $state);
        }

        $step = $this->profiles->step($accountId);
        if ($step === null) {
            $this->consumeChallenge($challengeId, $state, 'no_eligible_profiles');

            return $this->failure(401, 'auth.no_eligible_profiles');
        }

        $retry = $this->failedAttempt($challengeId, $state, $nextNonce, $maximumAttempts, 'auth.invalid_profile');
        if (isset($retry['body']['submission_nonce'])) {
            $retry['body'] += $this->profileSelectionBody($challengeId, $state, $nextNonce, $step);
        }

        return $retry;
    }

    /** @param array<string, mixed> $state @param array<string, mixed> $step @return array<string, mixed> */
    private function profileSelectionBody(string $challengeId, array $state, string $nextNonce, array $step): array
    {
        return [
            'challenge_id' => $challengeId,
            'status' => 'pending',
            'provider_id' => $state['provider_id'],
            'step' => $step,
            'submission_nonce' => $nextNonce,
            'expires_in' => $this->remainingLifetime($state),
        ];
    }

    /** @param array<string, mixed> $state @return array{status: int, body: array<string, mixed>, headers: array<string, string>}|null */
    private function validateVerifiedChallenge(string $challengeId, array $state): ?array
    {
        if ($this->remainingLifetime($state) === 0) {
            $this->consumeChallenge($challengeId, $state, 'expired');

            return $this->failure(410, 'auth.challenge_expired');
        }

        $accountId = $state['authenticatable_identifier'] ?? null;
        if (! is_string($accountId) || $this->activeAccount($accountId) === null
            || ! $this->credentialIsCurrent($state) || ! $this->secondFactorIsCurrent($state)) {
            $this->consumeChallenge($challengeId, $state, 'verification_no_longer_current');

            return $this->failure(401, 'auth.invalid_credentials');
        }

        return null;
    }

    /** @param array<string, mixed> $state @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    private function completeChallenge(string $challengeId, array $state): array
    {
        $authorization = $this->issueAuthorizationCode($state);
        if ($authorization === null) {
            $this->consumeChallenge($challengeId, $state, 'expired');

            return $this->failure(410, 'auth.challenge_expired');
        }
        $this->consumeChallenge($challengeId, $state, 'completed');

        return $this->result(200, [
            'challenge_id' => $challengeId,
            'status' => 'complete',
            ...$authorization,
            'token_endpoint' => '/api/v1/authentication/exchange',
        ]);
    }

    /** @return array{authorization_code: string, code_expires_in: int}|null */
    private function issueAuthorizationCode(array $state): ?array
    {
        $now = now()->getTimestamp();
        $codeTtl = min((int) config('authentication-providers.authorization_code.expires_in_seconds', 60), $state['expires_at'] - $now);
        if ($codeTtl <= 0) {
            return null;
        }

        $authorizationCode = $this->randomToken();
        Cache::put($this->codeKey(hash('sha256', $authorizationCode)), [
            'authenticatable_identifier' => $state['authenticatable_identifier'],
            'client_id' => $state['client_id'],
            'password_attachment_id' => $state['password_attachment_id'],
            'oauth_grant_request_id' => $state['oauth_grant_request_id'] ?? null,
            'password_credential_revision' => $state['password_credential_revision'],
            'provider_id' => $state['provider_id'],
            'totp_attachment_id' => $state['totp_attachment_id'] ?? null,
            'totp_verified' => $state['totp_verified'] ?? false,
            'profile_id' => $state['profile_id'] ?? null,
            'expires_at' => $now + $codeTtl,
        ], $codeTtl);

        return [
            'authorization_code' => $authorizationCode,
            'code_expires_in' => $codeTtl,
        ];
    }

    /** @param array<string, mixed> $state @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    private function failedAttempt(string $challengeId, array $state, string $nextNonce, int $maximumAttempts, string $errorCode): array
    {
        if ((int) ($state['attempts'] ?? 0) >= $maximumAttempts) {
            $this->consumeChallenge($challengeId, $state, 'attempts_exhausted');

            return $this->failure(401, 'auth.invalid_credentials');
        }

        $this->storeChallenge($challengeId, $state);
        $this->audit('challenge_step_failed', $state, 'invalid_submission');

        return $this->result(401, [
            'error' => ['code' => $errorCode, 'message' => 'Authentication could not be completed.'],
            'challenge_id' => $challengeId,
            'step_id' => $state['step_id'],
            'submission_nonce' => $nextNonce,
            'expires_in' => $this->remainingLifetime($state),
        ]);
    }

    private function credentialIsCurrent(array $state): bool
    {
        $revision = $state['password_credential_revision'] ?? null;
        $attachment = $this->findAttachment(
            $state['password_attachment_id'] ?? null,
            $state['authenticatable_identifier'] ?? null,
            self::PasswordProvider,
        );
        $credential = $attachment === null ? null : $this->credentials->read($attachment);

        return is_string($revision) && $credential !== null && hash_equals($revision, $credential['revision']);
    }

    private function resolveAuthenticatable(string $identifier): ?Authenticatable
    {
        if (Str::isUuid($identifier)) {
            return $this->activeAccount($identifier);
        }

        if (Str::isUlid($identifier)) {
            $profile = Profile::query()->find($identifier);

            return $this->activeAccount($profile?->AccountIdentifier);
        }

        $identityKey = $this->emails->canonicalKey($identifier);
        $emailIdentity = $identityKey === null ? null : $this->emails->verifiedByKey($identityKey);

        return $this->activeAccount($emailIdentity['account'] ?? null);
    }

    private function activeAccount(?string $identifier): ?Authenticatable
    {
        if ($identifier === null || BannedAuthenticatable::blocksGlobalAccess($identifier)) {
            return null;
        }

        return Authenticatable::query()
            ->where('AuthenticatableType', 'Account')
            ->whereHas('account', fn (Builder $accounts) => $accounts->whereNull('ClosedAt'))
            ->find($identifier);
    }

    private function enrolledSecondFactor(mixed $identifier): ?string
    {
        if (! is_string($identifier)) {
            return null;
        }

        return $this->resolveAttachment($identifier, self::TotpProvider, requireAvailable: false)?->getKey();
    }

    private function secondFactorIsCurrent(array $state): bool
    {
        $current = $this->enrolledSecondFactor($state['authenticatable_identifier'] ?? null);
        if ($current === null) {
            return true;
        }

        return ($state['totp_verified'] ?? false)
            && $current === ($state['totp_attachment_id'] ?? null)
            && $this->factors->canFollow($state['provider_id'], self::TotpProvider);
    }

    private function resolveAttachment(string $authenticatableIdentifier, string $friendlyProviderIdentifier, bool $requireAvailable = true): ?AttachedAuthenticationProvider
    {
        $provider = AuthenticationProvider::query()
            ->where('ProviderFriendlyIdentifier', $friendlyProviderIdentifier)
            ->when($requireAvailable, fn ($query) => $query->where('bCanUserLoginWithProvider', true))
            ->first();

        return $provider?->ProviderFriendlyIdentifier === $friendlyProviderIdentifier ? AttachedAuthenticationProvider::query()
            ->where('AuthenticatableIdentifier', $authenticatableIdentifier)
            ->where('AuthenticationProviderIdentifier', $provider->AuthenticationProviderIdentifier)
            ->where('ProviderState', 'Verified')
            ->first() : null;
    }

    private function findAttachment(mixed $identifier, mixed $subject, string $provider): ?AttachedAuthenticationProvider
    {
        if (! is_string($identifier) || ! is_string($subject)) {
            return null;
        }

        return AttachedAuthenticationProvider::query()->where('AuthenticatableIdentifier', $subject)
            ->where('ProviderState', 'Verified')
            ->whereHas('authenticationProvider', fn (Builder $definition) => $definition
                ->where('ProviderFriendlyIdentifier', $provider)->where('bCanUserLoginWithProvider', true))
            ->find($identifier);
    }

    /** @return array{authenticatable_id: string, account_id: string|null, profile_id: string|null, email: string, email_verified: true, display_name: string|null}|null */
    private function identityPayload(Authenticatable $authenticatable, ?Profile $profile): ?array
    {
        $email = $this->emails->primaryVerified($authenticatable->AuthenticatableIdentifier);

        if (! $email) {
            return null;
        }

        return [
            'authenticatable_id' => $authenticatable->AuthenticatableIdentifier,
            'account_id' => $authenticatable->AuthenticatableIdentifier,
            'profile_id' => $profile?->ProfileIdentifier,
            'email' => $email,
            'email_verified' => true,
            'display_name' => $profile === null ? null : $this->profiles->displayName($profile),
        ];
    }

    /** @param array<string, mixed> $state */
    private function bindingMatches(array $state, string $clientId, ?string $ipAddress, ?string $userAgent): bool
    {
        return hash_equals((string) ($state['client_id'] ?? ''), $clientId)
            && hash_equals((string) ($state['ip_hash'] ?? ''), $this->bindingHash($ipAddress ?? ''))
            && hash_equals((string) ($state['user_agent_hash'] ?? ''), $this->bindingHash($userAgent ?? ''));
    }

    /** @param array<string, mixed> $state */
    private function currentChallenge(string $challengeId): ?array
    {
        $persisted = $this->progress->get($challengeId);
        if ($persisted !== null) {
            return $persisted;
        }
        $state = Cache::get($this->challengeKey($challengeId));

        return is_array($state) ? $state : null;
    }

    private function storeChallenge(string $challengeId, array $state): void
    {
        if (ChallengeProgressStore::isPersistentStep($state['step_id'] ?? null)) {
            $this->progress->put($challengeId, $state);
            Cache::forget($this->challengeKey($challengeId));

            return;
        }

        Cache::put($this->challengeKey($challengeId), $state, max(1, $this->remainingLifetime($state)));
    }

    /** @param array<string, mixed> $state */
    private function consumeChallenge(string $challengeId, array $state, string $outcome): void
    {
        Cache::forget($this->challengeKey($challengeId));
        $this->progress->forget($challengeId);
        Cache::put($this->consumedKey($challengeId), true, 900);
        $this->audit('challenge_consumed', $state, $outcome);
    }

    /** @param array<string, mixed> $state */
    private function remainingLifetime(array $state): int
    {
        return max(0, (int) ($state['expires_at'] ?? 0) - now()->getTimestamp());
    }

    private function primaryProviders(): array
    {
        $providers = (array) config('authentication-providers.providers', []);
        $password = $providers[self::PasswordProvider] ?? null;
        if (! is_array($password) || ! isset($password['actions']['start']) || ! $this->factors->isPrimary(self::PasswordProvider)) {
            return [];
        }

        unset($password['recovery']);

        return [self::PasswordProvider => $password];
    }

    /** @return array<string, mixed>|null */
    private function stepContract(string $providerId, string $stepId): ?array
    {
        $providers = (array) config('authentication-providers.providers', []);
        foreach ($providers[$providerId]['steps'] ?? [] as $step) {
            if (($step['id'] ?? null) === $stepId) {
                return $step;
            }
        }

        return null;
    }

    private function randomToken(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    private function subjectHash(string $identifier): string
    {
        return hash_hmac('sha256', mb_strtolower(trim($identifier), 'UTF-8'), $this->hashKey());
    }

    private function bindingHash(string $value): string
    {
        return hash_hmac('sha256', $value, $this->hashKey());
    }

    private function hashKey(): string
    {
        return (string) config('app.key', 'epic-nova-auth-challenge');
    }

    /** @param array<string, mixed> $state */
    private function rateLimitKey(array $state, ?string $ipAddress): string
    {
        $bucket = ($state['step_id'] ?? null) === LoginProfileSelection::STEP ? 'profile-selection:' : '';

        return 'authentication-challenge:attempt:'.$bucket.hash('sha256', implode('|', [
            (string) ($state['provider_id'] ?? ''),
            (string) ($state['subject_hash'] ?? ''),
            (string) ($state['client_id'] ?? ''),
            $this->bindingHash($ipAddress ?? ''),
        ]));
    }

    private function challengeKey(string $challengeId): string
    {
        return 'authentication-challenge:'.hash('sha256', $challengeId);
    }

    private function consumedKey(string $challengeId): string
    {
        return 'authentication-challenge-consumed:'.hash('sha256', $challengeId);
    }

    private function challengeLockKey(string $challengeId): string
    {
        return 'authentication-challenge-lock:'.hash('sha256', $challengeId);
    }

    public function renewPortalAccess(
        #[\SensitiveParameter] string $refresh,
        string $clientId,
        #[\SensitiveParameter] string $clientSecret,
        bool $revoke,
        bool $includeAccountAccess = false,
        #[\SensitiveParameter] ?array $operator = null,
    ): array {
        $portal = app(PortalAccountAccess::class);
        $client = OAuthClient::query()->find($clientId);
        if ($client === null || ! $portal->allows($client) || ! Hash::check($clientSecret, $client->ClientSecretHash)) {
            return $this->failure(401, 'auth.invalid_client');
        }

        $key = $this->portalRefreshKey($refresh);
        try {
            return Cache::lock($key.':lock', 5)->block(2, function () use ($key, $client, $portal, $revoke, $includeAccountAccess, $operator): array {
                $state = Cache::get($key);
                if (! is_array($state) || ($state['client_id'] ?? null) !== $client->getKey()
                    || ($state['expires_at'] ?? 0) <= now()->timestamp) {
                    return $this->failure(401, 'auth.invalid_credentials');
                }
                if ($revoke) {
                    app(PortalOperatorSession::class)->close($state);
                    Cache::forget($key);

                    return $this->result(200, ['revoked' => true]);
                }

                $subject = $state['authenticatable_identifier'];
                $account = $this->activeAccount($subject);
                $profileId = $state['profile_id'] ?? null;
                $profile = $profileId === null ? null : $this->profiles->find($subject, $profileId);
                if (! $account || ! $this->credentialIsCurrent($state) || ! $this->secondFactorIsCurrent($state)
                    || ($profileId === null ? $this->profiles->hasEligibleProfiles($subject) : $profile === null)
                    || $this->identityPayload($account, $profile) === null) {
                    app(PortalOperatorSession::class)->close($state);
                    Cache::forget($key);

                    return $this->failure(401, 'auth.invalid_credentials');
                }

                if ($operator !== null) {
                    $access = app(PortalOperatorSession::class)->exchange($state, $account, $operator);
                    if (! Cache::put($key, $state, max(1, $state['expires_at'] - now()->timestamp))) {
                        app(PortalOperatorSession::class)->close($state);

                        return $this->failure(503, 'auth.provider_unavailable');
                    }

                    return $access === null ? $this->failure(403, 'auth.access_denied')
                        : $this->result(200, ['operator_access' => $access]);
                }
                $grant = ['portal_access' => $portal->issue($account, $client, $profile)];
                // Older portal sessions requested both grants before the refresh record tracked the opt-in.
                if ($includeAccountAccess && ($state['settings_requested'] ?? true) === true) {
                    $settings = app(AccountSettingsAccess::class);
                    if ($settings->allows($client)) {
                        $grant['account_access'] = $settings->issue(
                            $subject, $client, $state['password_attachment_id'], $state['password_credential_revision'], $state['expires_at'],
                        );
                    }
                }

                return $this->result(200, $grant);
            });
        } catch (LockTimeoutException) {
            return $this->failure(503, 'auth.provider_unavailable');
        }
    }

    private function portalRefreshKey(string $refresh): string
    {
        return 'nova:portal-refresh:'.hash('sha256', $refresh);
    }

    private function codeKey(string $codeHash): string
    {
        return 'authentication-authorization-code:'.$codeHash;
    }

    private function codeLockKey(string $codeHash): string
    {
        return 'authentication-authorization-code-lock:'.$codeHash;
    }

    /** @param array<string, mixed> $body @param array<string, string> $headers @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    private function result(int $status, array $body, array $headers = []): array
    {
        return ['status' => $status, 'body' => $body, 'headers' => [...$headers, 'Cache-Control' => 'no-store']];
    }

    /** @return array{status: int, body: array<string, mixed>, headers: array<string, string>} */
    private function failure(int $status, string $code): array
    {
        return $this->result($status, [
            'error' => ['code' => $code, 'message' => 'Authentication could not be completed.'],
        ]);
    }

    /** @param array<string, mixed> $state */
    private function audit(string $event, array $state, string $outcome): void
    {
        Log::info('Authentication challenge event.', [
            'event' => $event,
            'outcome' => $outcome,
            'provider' => $state['provider_id'] ?? null,
            'client_id' => $state['client_id'] ?? null,
            'subject_hash' => $state['subject_hash'] ?? null,
        ]);
    }
}
