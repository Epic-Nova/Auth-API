<?php

namespace App\Services\Authentication;

use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\NativeDeviceGrant;
use App\Models\Authorisation\BannedAuthenticatable;
use Illuminate\Cache\DatabaseLock;
use Illuminate\Support\Facades\DB;
use RuntimeException;
use SensitiveParameter;

final class NativeDeviceAuthorization
{
    public const string USER_CODE_PATTERN = '/\A[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}\z/';

    private const int LIFETIME_SECONDS = 600;

    private const int POLL_SECONDS = 5;

    private const int WAIT_SLOTS = 4;

    private const int WAIT_LEASE_SECONDS = 25;

    private const int WAIT_CHECK_MICROSECONDS = 200_000;

    private const string ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

    public function __construct(
        private PortalAccountAccess $portal,
        private NativeOperatorAccess $operator,
        private NativeDeviceApprovalAccess $nativeApproval,
    ) {}

    /** @return array{device_code: string, user_code: string, verification_uri: string, expires_in: int, interval: int} */
    public function start(string $challenge): array
    {
        $uri = $this->verificationUri();
        abort_if($uri === null, 503, 'Native sign-in is unavailable.');
        $now = now()->toImmutable();
        $deviceCode = $this->base64url(random_bytes(32));
        $code = '';
        for ($i = 0; $i < 10; $i++) {
            $code .= self::ALPHABET[random_int(0, strlen(self::ALPHABET) - 1)];
        }
        $userCode = substr($code, 0, 5).'-'.substr($code, 5);
        NativeDeviceGrant::query()->create([
            'DeviceCodeHash' => hash('sha256', $deviceCode),
            'UserCodeHash' => $this->userCodeHash($userCode),
            'CodeChallenge' => $challenge,
            'State' => 'Pending',
            'PollInterval' => self::POLL_SECONDS,
            'NextPollAt' => $now->addSeconds(self::POLL_SECONDS),
            'ExpiresAt' => $now->addSeconds(self::LIFETIME_SECONDS),
        ]);

        return [
            'device_code' => $deviceCode,
            'user_code' => $userCode,
            'verification_uri' => $uri,
            'expires_in' => self::LIFETIME_SECONDS,
            'interval' => self::POLL_SECONDS,
        ];
    }

    public function decide(#[SensitiveParameter] string $userCode, string $choice, array $approvalClaims): bool
    {
        if ($this->approvalAudience($approvalClaims) === null || ! is_string($approvalClaims['jti'] ?? null)) {
            return false;
        }

        return DB::connection('AuthConnection')->transaction(function () use ($userCode, $choice, $approvalClaims): bool {
            $grant = NativeDeviceGrant::query()->where('UserCodeHash', $this->userCodeHash($userCode))->lockForUpdate()->first();
            if ($grant === null || $grant->State !== 'Pending' || $grant->ExpiresAt->timestamp <= now()->timestamp) {
                return false;
            }

            $grant->update([
                'State' => $choice === 'approve' ? 'Approved' : 'Denied',
                'PortalTokenIdentifier' => $choice === 'approve' ? $approvalClaims['jti'] : null,
            ]);

            return true;
        });
    }

    /** @return array<string, mixed> */
    public function poll(#[SensitiveParameter] string $deviceCode, #[SensitiveParameter] string $verifier, int $wait = 0): array
    {
        $hash = hash('sha256', $deviceCode);
        $challenge = $this->base64url(hash('sha256', $verifier, true));
        $result = $this->pollState($hash, $challenge, wantsWait: $wait > 0);
        if ($wait > 0 && ($result['error'] ?? null) === 'authorization_pending') {
            return $this->waitForDecision($hash, $challenge, min(20, $wait));
        }

        return $result;
    }

    /** Called only by the confidential portal exchange. Never expose approval claims to native callers. */
    public function consumePortalApproval(#[SensitiveParameter] string $deviceCode, #[SensitiveParameter] string $verifier): ?array
    {
        $result = $this->pollState(hash('sha256', $deviceCode), $this->base64url(hash('sha256', $verifier, true)),
            wantsWait: true, portalOnly: true);

        return $result['portal_claims'] ?? null;
    }

    /** @return array<string, mixed> */
    private function pollState(string $hash, string $challenge, bool $awaited = false, bool $wantsWait = false, bool $portalOnly = false): array
    {
        return DB::connection('AuthConnection')->transaction(function () use ($hash, $challenge, $awaited, $wantsWait, $portalOnly): array {
            $grant = NativeDeviceGrant::query()->lockForUpdate()->find($hash);
            if ($grant === null && $awaited) {
                return ['error' => 'expired_token'];
            }
            if ($grant === null || ! hash_equals($grant->CodeChallenge, $challenge)) {
                return ['error' => 'invalid_grant'];
            }

            $now = now()->toImmutable();
            if ($grant->State === 'Consumed' || $grant->ExpiresAt->timestamp <= $now->timestamp) {
                return ['error' => 'expired_token'];
            }
            if ($grant->State === 'Denied') {
                return ['error' => 'access_denied'];
            }
            if ($portalOnly && $grant->State !== 'Approved') {
                return ['error' => 'access_denied'];
            }
            $opensInitialWait = $wantsWait && ! $grant->bHasPolled;
            if (! $awaited && ! $opensInitialWait && $grant->NextPollAt->timestamp > $now->timestamp) {
                $interval = min(30, $grant->PollInterval + self::POLL_SECONDS);
                $grant->update(['PollInterval' => $interval, 'NextPollAt' => $now->addSeconds($interval), 'bHasPolled' => true]);

                return ['error' => 'slow_down'];
            }
            if ($grant->State === 'Pending') {
                if (! $awaited) {
                    $grant->update(['NextPollAt' => $now->addSeconds($grant->PollInterval), 'bHasPolled' => true]);
                }

                return ['error' => 'authorization_pending'];
            }

            $result = $this->issueApproved($grant, $portalOnly);
            $grant->update(['State' => isset($result['error']) ? 'Denied' : 'Consumed', 'PortalTokenIdentifier' => null]);

            return $result;
        });
    }

    /** @return array<string, mixed> */
    private function waitForDecision(string $hash, string $challenge, int $seconds): array
    {
        $pending = ['error' => 'authorization_pending'];
        // Auth replicas share this DB, even when their application caches are local.
        $connection = DB::connection('AuthConnection');
        $grant = new DatabaseLock($connection, 'NativeDeviceWaitLocks', 'grant:'.$hash, self::WAIT_LEASE_SECONDS);
        if (! $grant->get()) {
            return $pending;
        }

        try {
            for ($index = 0; $index < self::WAIT_SLOTS; $index++) {
                $slot = new DatabaseLock($connection, 'NativeDeviceWaitLocks', 'slot:'.$index, self::WAIT_LEASE_SECONDS);
                if (! $slot->get()) {
                    continue;
                }

                try {
                    $deadline = hrtime(true) + $seconds * 1_000_000_000;
                    do {
                        $state = NativeDeviceGrant::query()->whereKey($hash)->where('ExpiresAt', '>', now())->value('State');
                        if ($state !== 'Pending') {
                            return $this->pollState($hash, $challenge, awaited: true);
                        }
                        $remaining = (int) ceil(($deadline - hrtime(true)) / 1_000);
                        if ($remaining > 0) {
                            usleep(min(self::WAIT_CHECK_MICROSECONDS, $remaining));
                        }
                    } while ($remaining > 0);
                } finally {
                    $slot->release();
                }

                break;
            }
        } finally {
            $grant->release();
        }

        return $pending;
    }

    private function issueApproved(NativeDeviceGrant $grant, bool $portalOnly): array
    {
        $token = IssuedToken::query()->where('TokenType', 'Access')->where('TokenState', 'Active')
            ->lockForUpdate()->find($grant->PortalTokenIdentifier);
        if ($token === null || $token->TokenExpiry->timestamp <= now()->timestamp
            || BannedAuthenticatable::blocksGlobalAccess($token->IssuedToAuthenticatable)) {
            return ['error' => 'access_denied'];
        }
        $claims = json_decode($token->TokenPayload, true, 8);
        $audience = is_array($claims) ? $this->approvalAudience($claims) : null;
        if ($audience === null) {
            return ['error' => 'access_denied'];
        }
        try {
            $verified = $audience === NativeDeviceApprovalAccess::AUDIENCE
                ? $this->nativeApproval->verify($claims, $token)
                : $this->portal->verify($claims, $token);
        } catch (RuntimeException) {
            return ['error' => 'access_denied'];
        }

        if ($portalOnly) {
            return $audience === PortalAccountAccess::AUDIENCE
                ? ['portal_claims' => $verified] : ['error' => 'access_denied'];
        }

        return $this->operator->issue($token->IssuedToAuthenticatable, $verified);
    }

    private function approvalAudience(array $claims): ?string
    {
        if (DeploymentTokenAccess::isBound($claims)) {
            return null;
        }
        $audience = match ($claims['token_use'] ?? null) {
            PortalAccountAccess::USE => PortalAccountAccess::AUDIENCE,
            NativeDeviceApprovalAccess::USE => NativeDeviceApprovalAccess::AUDIENCE,
            default => null,
        };

        return $audience !== null && ($claims['aud'] ?? null) === [$audience] ? $audience : null;
    }

    private function userCodeHash(string $code): string
    {
        $key = config('app.key');
        abort_if(! is_string($key) || $key === '', 503, 'Native sign-in is unavailable.');

        return hash_hmac('sha256', 'native-login:user-code:'.$code, $key);
    }

    private function base64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private function verificationUri(): ?string
    {
        $uri = config('native-login.verification_uri');
        if (! is_string($uri) || strlen($uri) > 512 || filter_var($uri, FILTER_VALIDATE_URL) === false) {
            return null;
        }

        $url = parse_url($uri);
        if (! is_array($url) || ($url['path'] ?? null) !== '/network/device/'
            || array_intersect_key($url, array_flip(['user', 'pass', 'query', 'fragment'])) !== []) {
            return null;
        }
        $loopback = ($url['scheme'] ?? null) === 'http' && in_array($url['host'] ?? null, ['127.0.0.1', '[::1]', 'localhost'], true);

        return $loopback || ($url['scheme'] ?? null) === 'https' ? $uri : null;
    }
}
