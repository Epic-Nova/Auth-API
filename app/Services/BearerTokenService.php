<?php

namespace App\Services;

use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\Server;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Services\Authentication\DeploymentTokenAccess;
use App\Services\Authentication\NativeDeviceApprovalAccess;
use App\Services\Authentication\NativeOperatorAccess;
use App\Services\Authentication\PortalAccountAccess;
use Exception;
use Jose\Component\Checker\AlgorithmChecker;
use Jose\Component\Checker\HeaderCheckerManager;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\PS512;
use Jose\Component\Signature\JWSTokenSupport;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Jose\Component\Signature\Serializer\JWSSerializerManager;
use RuntimeException;
use Throwable;

class BearerTokenService
{
    public function __construct(private readonly ?ServerInstanceAuthority $authority = null) {}

    public function resolvePayloadFromBearer(?string $bearerToken, ?string $workloadAudience = null): array
    {
        if (! $bearerToken) {
            throw new RuntimeException('Bearer token missing.');
        }

        $serializerManager = new JWSSerializerManager([new CompactSerializer]);
        $headerChecker = new HeaderCheckerManager([new AlgorithmChecker(['PS512'])], [new JWSTokenSupport]);
        $verifier = new JWSVerifier(new AlgorithmManager([new PS512]));
        $jwk = new JWK(config('auth.jwk'));

        try {
            $jws = $serializerManager->unserialize($bearerToken);
            $headerChecker->check($jws, 0);

            if (! $verifier->verifyWithKey($jws, $jwk, 0)) {
                throw new RuntimeException('Bearer token signature is invalid.');
            }

            $serializedPayload = (string) $jws->getPayload();
            $payload = json_decode($serializedPayload, true, 512, JSON_THROW_ON_ERROR);
            $type = $jws->getSignature(0)->getProtectedHeader()['typ'] ?? null;
        } catch (Exception $exception) {
            throw new RuntimeException('Bearer token validation failed: '.$exception->getMessage(), previous: $exception);
        }

        if (! is_array($payload) || ! is_string($payload['jti'] ?? null)) {
            throw new RuntimeException('Bearer token identifier missing.');
        }

        $issuedToken = IssuedToken::query()->find($payload['jti']);

        if (! $issuedToken) {
            throw new RuntimeException('Issued token not found.');
        }

        if ($issuedToken->TokenState !== 'Active') {
            throw new RuntimeException('Issued token is not active.');
        }

        if ($issuedToken->TokenExpiry->isPast()) {
            throw new RuntimeException('Issued token expired.');
        }

        if (! hash_equals($issuedToken->TokenPayload, $serializedPayload)) {
            throw new RuntimeException('Bearer token does not match its registry entry.');
        }

        if ($issuedToken->isWorkload() || ($payload['token_use'] ?? null) === IssuedToken::WORKLOAD_USE || $type === IssuedToken::WORKLOAD_JWT_TYPE) {
            if ($type !== IssuedToken::WORKLOAD_JWT_TYPE) {
                throw new RuntimeException('Invalid workload token type.');
            }

            $this->validateWorkload($payload, $issuedToken, $workloadAudience);
        } elseif ($workloadAudience !== null) {
            throw new RuntimeException('Workload token required.');
        }

        $account = $issuedToken->IssuedToAuthenticatable;
        if (is_string($account) && is_array($payload['sub'] ?? null)
            && in_array('account_id:'.$account, $payload['sub'], true)
            && BannedAuthenticatable::blocksGlobalAccess($account)) {
            throw new RuntimeException('Account access is restricted.');
        }

        if ($type === DeploymentTokenAccess::JWT_TYPE || DeploymentTokenAccess::isBound($payload) || ($payload['token_use'] ?? null) === DeploymentTokenAccess::USE) {
            if ($type !== DeploymentTokenAccess::JWT_TYPE || $workloadAudience !== null) {
                throw new RuntimeException('Invalid deployment credential type.');
            }

            return app(DeploymentTokenAccess::class)->verify($payload, $issuedToken);
        }

        if ($type === NativeDeviceApprovalAccess::JWT_TYPE || ($payload['token_use'] ?? null) === NativeDeviceApprovalAccess::USE) {
            if ($type !== NativeDeviceApprovalAccess::JWT_TYPE || $workloadAudience !== null
                || request()->method() !== 'POST' || request()->route()?->uri() !== 'api/v1/native-login/decision') {
                throw new RuntimeException('Native device approval credential is outside its allowed scope.');
            }

            return app(NativeDeviceApprovalAccess::class)->verify($payload, $issuedToken);
        }
        if ($type === NativeOperatorAccess::JWT_TYPE || ($payload['token_use'] ?? null) === NativeOperatorAccess::USE) {
            if ($type !== NativeOperatorAccess::JWT_TYPE || $workloadAudience !== null) {
                throw new RuntimeException('Invalid native operator credential type.');
            }

            return app(NativeOperatorAccess::class)->verify($payload, $issuedToken, request());
        }

        if ($type === PortalAccountAccess::APPROVAL_TYPE || ($payload['token_use'] ?? null) === PortalAccountAccess::APPROVAL_USE) {
            if ($type !== PortalAccountAccess::APPROVAL_TYPE || ($payload['token_use'] ?? null) !== PortalAccountAccess::APPROVAL_USE) {
                throw new RuntimeException('Invalid consent credential type.');
            }

            return app(PortalAccountAccess::class)->verify($payload, $issuedToken);
        }

        if (($payload['token_use'] ?? null) === PortalAccountAccess::USE) {
            return app(PortalAccountAccess::class)->verify($payload, $issuedToken);
        }

        return $payload;
    }

    private function validateWorkload(array $payload, IssuedToken $token, ?string $audience): void
    {
        $now = now()->timestamp;
        if (! $token->isWorkload()
            || $token->IssuedRefreshTokenJTI !== null
            || ($payload['token_use'] ?? null) !== IssuedToken::WORKLOAD_USE
            || ($payload['iss'] ?? null) !== config('auth.jwt.issuer')
            || ! is_int($payload['iat'] ?? null) || $payload['iat'] > $now
            || ! is_int($payload['nbf'] ?? null) || $payload['nbf'] > $now
            || ! is_int($payload['exp'] ?? null) || $payload['exp'] <= $now
            || $payload['exp'] !== $token->TokenExpiry->timestamp
            || $audience === null || $audience === '' || ! is_array($payload['aud'] ?? null) || ! in_array($audience, $payload['aud'], true)
            || ! is_string($payload['application_id'] ?? null)
            || ! is_string($payload['instance_id'] ?? null) || $payload['instance_id'] !== $token->WorkloadInstanceIdentifier
            || ! is_string($payload['recipient_kid'] ?? null) || $payload['recipient_kid'] === ''
            || ($payload['sub'] ?? null) !== ['authenticatable_id:'.$token->IssuedToAuthenticatable]
        ) {
            throw new RuntimeException('Invalid workload token claims.');
        }

        $server = Server::query()->with('authenticatable')->find($token->IssuedToAuthenticatable);
        if ($server === null || $server->authenticatable === null || ! $server->bIsActive || $server->ShardIdentifier !== $payload['application_id']) {
            throw new RuntimeException('Workload registration is no longer active.');
        }

        $privileges = ServerWorkloadPrivileges::resolve($server->authenticatable);
        if (array_intersect_key($payload, $privileges) !== $privileges) {
            throw new RuntimeException('Workload privileges changed.');
        }

        try {
            $active = $this->authority?->isActive($payload['application_id'], $payload['instance_id'], $payload['recipient_kid']) ?? false;
        } catch (Throwable $exception) {
            throw new RuntimeException('Workload authority unavailable.', previous: $exception);
        }

        if (! $active) {
            throw new RuntimeException('Workload instance is no longer active.');
        }
    }
}
