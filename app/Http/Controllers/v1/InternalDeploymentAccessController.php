<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Models\Authentication\Account;
use App\Models\Authentication\IssuedToken;
use App\Services\Authentication\PortalAccountAccess;
use App\Services\BearerTokenService;
use App\Services\ServerWorkloadPrivileges;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use JsonException;
use RuntimeException;

final class InternalDeploymentAccessController extends Controller
{
    private const string BYPASS_PERMISSION = 'com.epicnova.permissions.deployments.gateway_bypass';

    public function __invoke(Request $request, BearerTokenService $tokens): JsonResponse
    {
        $file = config('infrastructure.workload_verifier_token_file');
        $secret = is_string($file) && $file !== '' ? @file_get_contents($file, length: 46) : false;
        $credential = $request->headers->all('X-Infra-Authority');
        if (! is_string($secret) || preg_match('~\A([A-Za-z0-9_-]{43})(?:\r?\n)?\z~', $secret, $matches) !== 1
            || count($credential) !== 1 || ! hash_equals($matches[1], $credential[0])) {
            return $this->decision(403);
        }

        try {
            $input = $request->isJson() && $request->query() === [] && strlen($request->getContent()) <= 512
                ? json_decode($request->getContent(), true, 4, JSON_THROW_ON_ERROR)
                : null;
        } catch (JsonException) {
            $input = null;
        }
        if (! is_array($input) || count($input) !== 3 || ! is_string($input['instance_id'] ?? null)
            || preg_match('~\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z~', $input['instance_id']) !== 1
            || ! in_array($input['environment'] ?? null, ['production', 'staging', 'development'], true)
            || ! in_array($input['deployment'] ?? null, ['release', 'beta', 'alpha', 'testing'], true)) {
            return $this->decision(422);
        }

        $authorization = $request->headers->all('Authorization');
        $bearer = $request->bearerToken();
        if (count($authorization) !== 1 || $bearer === null || strlen($bearer) > 7793) {
            return $this->decision(401);
        }

        try {
            $claims = $tokens->resolvePayloadFromBearer($bearer);
        } catch (RuntimeException) {
            return $this->decision(401);
        }
        $account = $this->activeAccount($claims);
        if ($account === null) {
            return $this->decision(401);
        }

        $permissions = $claims['Permissions'] ?? null;
        $required = [
            self::BYPASS_PERMISSION,
            'com.epicnova.permissions.environments.'.$input['environment'],
            'com.epicnova.permissions.deployments.'.$input['deployment'],
        ];
        if (! is_array($permissions) || ! array_is_list($permissions)
            || ! array_all($required, static fn (string $permission): bool => in_array($permission, $permissions, true))) {
            return $this->decision(403);
        }

        $current = ServerWorkloadPrivileges::resolve($account->authenticatable)['Permissions'];
        $allowed = array_all($required, static fn (string $permission): bool => in_array($permission, $current, true));

        return $this->decision($allowed ? 200 : 403);
    }

    private function activeAccount(array $claims): ?Account
    {
        $now = now()->timestamp;
        if (($claims['iss'] ?? null) !== config('auth.jwt.issuer') || ! is_string($claims['jti'] ?? null)
            || isset($claims['grant_type']) || ! $this->acceptsAudience($claims)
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

        $issuedTo = IssuedToken::query()->whereKey($claims['jti'])->where('TokenState', 'Active')
            ->where('TokenType', 'Access')->value('IssuedToAuthenticatable');
        if ($issuedTo !== $accountId) {
            return null;
        }

        return Account::query()->whereNull('ClosedAt')
            ->withWhereHas('authenticatable', fn ($identity) => $identity->where('AuthenticatableType', 'Account'))
            ->find($accountId);
    }

    private function acceptsAudience(array $claims): bool
    {
        $audience = $claims['aud'] ?? null;
        if (($claims['token_use'] ?? null) === PortalAccountAccess::USE) {
            return $audience === [PortalAccountAccess::AUDIENCE];
        }

        return ! isset($claims['token_use']) && is_array($audience) && array_is_list($audience)
            && (in_array('com.epicnova.shard.core', $audience, true) || in_array('com.epicnova.gateway', $audience, true));
    }

    private function subject(array $subjects, string $prefix): ?string
    {
        $matching = array_values(array_filter($subjects, static fn (mixed $subject): bool => is_string($subject)
            && str_starts_with($subject, $prefix)));
        $identifier = count($matching) === 1 ? substr($matching[0], strlen($prefix)) : null;

        return $identifier !== null && Str::isUuid($identifier) ? $identifier : null;
    }

    private function decision(int $status): JsonResponse
    {
        return response()->json(['allowed' => $status === 200], $status, ['Cache-Control' => 'no-store']);
    }
}
