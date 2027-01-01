<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\CapabilityDiscoveryController;
use App\Http\Controllers\Controller;
use App\Http\Requests\v1\AuthenticationLoginRequest;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticatableUpdateLog;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\Server;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Services\Authentication\AuthenticationChallengeService;
use App\Services\Authentication\RefreshSession;
use App\Services\FieldAccess;
use App\Traits\IssuedTokenTrait;
use App\Traits\LoginTokenTrait;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class AuthenticationController extends Controller
{
    use IssuedTokenTrait;
    use LoginTokenTrait;

    /**
     * Matches: GET /api/v1/account
     * Returns its own self-describing capabilities registry matrix dynamically.
     */
    public function index()
    {
        // Query the master registry specifically for v1 -> auth
        $myCapabilities = CapabilityDiscoveryController::getCapabilitiesForFeature('v1', 'authentication');

        return response()->json([
            'feature' => 'auth',
            'version' => 'v1',
            'capabilities' => $myCapabilities,
        ]);
    }

    /**
     * @param  AuthLoginRequest  $request
     *
     * @throws ConnectionException
     *
     * @todo: Draw from AuthenticationProvidersParameters the parameters required, if this is a latent provider we need to flag it in the db as for mfa the user needs his request saved
     * (Multi Request Providers that require more that one request. They return a state id to reidentify within the process)
     */
    public function login(AuthenticationLoginRequest $request): JsonResponse
    {
        $data = $request->validated();
        if ($data['login_bypass'] ?? false) {
            return response()->json(['error' => 'Use a Nova ID challenge to sign in.'], 403);
        }

        $authenticatable = Authenticatable::query()
            ->where('AuthenticatableIdentifier', $data['authenticatable_identifier'])
            ->first();

        if (! $authenticatable) {
            return response()->json([
                'error' => 'Authenticatable not found.',
            ], 404);
        }

        if ($authenticatable->AuthenticatableType === 'Application' && Server::query()->whereKey($authenticatable->getKey())->exists()) {
            return response()->json(['error' => 'Server identities require server login.'], 403);
        }

        $provider = AuthenticationProvider::query()
            ->where('AuthenticationProviderIdentifier', $data['provider_identifier'])
            ->orWhere('ProviderFriendlyIdentifier', $data['provider_identifier'])
            ->first();

        if (! $provider) {
            return response()->json([
                'error' => 'Authentication provider not found.',
            ], 404);
        }

        if ($provider->ProviderFriendlyIdentifier === 'com.epicnova.authentication_provider.local-bypass'
            || ! $provider->bCanUserLoginWithProvider) {
            return response()->json([
                'error' => 'Authentication provider does not support user login.',
            ], 403);
        }
        if ($authenticatable->AuthenticatableType === 'Account'
            || AuthenticationChallengeService::requiresCredentialChallenge($provider->ProviderFriendlyIdentifier)) {
            return response()->json(['error' => 'Use a Nova ID challenge for this authentication provider.'], 403);
        }

        $providerParameters = $provider->parameters()->get();
        $providedParameters = collect($data['parameters'] ?? [])->keyBy('name');

        foreach ($providerParameters->where('bIsParameterRequired', true) as $providerParameter) {
            if (! $providedParameters->has($providerParameter->ParameterName)) {
                return response()->json([
                    'error' => 'Missing required authentication provider parameter.',
                    'required_parameter' => $providerParameter->ParameterName,
                ], 422);
            }
        }

        $attachedProvider = $authenticatable->attachedAuthenticationProviders()
            ->where('AuthenticationProviderIdentifier', $provider->AuthenticationProviderIdentifier)
            ->first();

        if (! $attachedProvider) {
            return response()->json([
                'error' => 'Authentication provider not attached to authenticatable.',
            ], 403);
        }

        if ($attachedProvider->ProviderState === 'Disabled') {
            return response()->json([
                'error' => 'Authentication provider is disabled for this authenticatable.',
            ], 403);
        }

        $providerBaseUrl = rtrim((string) config('services.authentication_providers.base_url'), '/');
        if ($providerBaseUrl === '') {
            return response()->json([
                'error' => 'Authentication provider service is not configured.',
            ], 500);
        }

        $providerResponse = Http::timeout((int) config('services.authentication_providers.timeout', 5))
            ->acceptJson()
            ->post($providerBaseUrl.'/api/auth/login', [
                'authenticatable_identifier' => $authenticatable->AuthenticatableIdentifier,
                'provider_identifier' => $provider->ProviderFriendlyIdentifier,
                'provider_data' => $attachedProvider->ProviderData,
                'input' => $data['input'],
                'parameters' => $data['parameters'] ?? [],
            ]);

        if (! $providerResponse->ok()) {
            Log::warning('Auth provider request failed.', [
                'status' => $providerResponse->status(),
                'provider' => $provider->ProviderFriendlyIdentifier,
            ]);

            return response()->json([
                'error' => 'Authentication provider unavailable.',
                'status' => $providerResponse->status(),
                'provider' => $provider->ProviderFriendlyIdentifier,
            ], 502);
        }

        if (! $providerResponse->json('ok', false)) {
            return response()->json([
                'error' => 'Invalid credentials.',
            ], 401);
        }

        $authenticatable->load('account.profile');
        $privileges = RefreshSession::privileges($authenticatable);

        $accountIdentifier = $authenticatable->account?->AccountIdentifier;
        if ($accountIdentifier !== null && BannedAuthenticatable::blocksGlobalAccess($accountIdentifier)) {
            return response()->json(['error' => 'Invalid credentials.'], 401);
        }
        $profileIdentifier = $authenticatable->account?->profile?->ProfileIdentifier;

        $subjects = array_values(array_filter([
            $authenticatable->AuthenticatableIdentifier
                ? 'authenticatable_id:'.$authenticatable->AuthenticatableIdentifier
                : null,
            $accountIdentifier ? 'account_id:'.$accountIdentifier : null,
            $profileIdentifier ? 'profile_id:'.$profileIdentifier : null,
        ]));

        $lifetime = (int) config('auth.jwt.access_ttl', 3600);

        $tokens = $this->generateTokenPair(
            $privileges['aud'],
            $privileges['Scopes'],
            $privileges['Permissions'],
            $privileges['Roles'],
            $subjects,
            $lifetime,
            0,
            $profileIdentifier
        );

        return response()->json([
            'token_type' => 'Bearer',
            'expires_in' => $lifetime,
            'access_token' => $tokens['access_token'],
            'refresh_token' => $tokens['refresh_token'],
            'access_token_jti' => $tokens['access_token_jti'],
            'refresh_token_jti' => $tokens['refresh_token_jti'],
        ]);
    }

    public function logout(Request $request): JsonResponse
    {
        $payload = $this->resolveBearerPayload($request);
        $this->revokeIssuedTokenByJti($payload['jti'] ?? null);

        return response()->json([
            'status' => 'logged_out',
        ]);
    }

    public function refresh(Request $request, RefreshSession $sessions): JsonResponse
    {
        $tokens = $sessions->rotate($request->bearerToken());
        if ($tokens === null) {
            return response()->json(['error' => 'Invalid refresh credential.'], 401, ['Cache-Control' => 'no-store']);
        }

        return response()->json($tokens, headers: ['Cache-Control' => 'no-store']);
    }

    public function validate(Request $request): JsonResponse
    {
        $payload = $this->resolveBearerPayload($request);

        return response()->json([
            'valid' => true,
            'payload' => $payload,
        ]);
    }

    public function revoke(Request $request): JsonResponse
    {
        $payload = $this->resolveBearerPayload($request);
        $subject = $payload['jti'];
        $requested = $request->validate(['jti' => ['sometimes', 'required', 'string', 'max:255']])['jti'] ?? $subject;
        abort_unless(hash_equals($subject, $requested), 403);
        $this->revokeIssuedTokenByJti($subject);

        return response()->json([
            'status' => 'revoked',
        ]);
    }

    public function introspect(Request $request): JsonResponse
    {
        $payload = $this->resolveBearerPayload($request);
        $issuedToken = IssuedToken::query()->find($payload['jti'] ?? null);

        return response()->json([
            'active' => (bool) $issuedToken && $issuedToken->TokenState === 'Active',
            'payload' => $payload,
            'token_state' => $issuedToken?->TokenState,
            'token_expiry' => $issuedToken?->TokenExpiry,
        ]);
    }

    public function listImpersonations(Request $request): JsonResponse
    {
        return response()->json([
            'impersonations' => [],
        ]);
    }

    public function impersonate(Request $request): JsonResponse
    {
        return response()->json([
            'status' => 'not_implemented',
        ], 501);
    }

    public function revokeImpersonation(Request $request): JsonResponse
    {
        return response()->json([
            'status' => 'not_implemented',
        ], 501);
    }

    public function listDelegation(Request $request): JsonResponse
    {
        return response()->json([
            'delegations' => [],
        ]);
    }

    public function delegate(Request $request): JsonResponse
    {
        return response()->json([
            'status' => 'not_implemented',
        ], 501);
    }

    public function revokeDelegation(Request $request): JsonResponse
    {
        return response()->json([
            'status' => 'not_implemented',
        ], 501);
    }

    public function lookupUpdateLogs(Request $request): JsonResponse
    {
        $authenticatableIdentifier = $request->string('authenticatable_identifier')->toString();

        $query = AuthenticatableUpdateLog::query();
        if ($authenticatableIdentifier !== '') {
            $query->where('AuthenticatableIdentifier', $authenticatableIdentifier);
        }

        return response()->json([
            'accounts_with_sessions' => IssuedToken::query()->where('TokenState', 'Active')->where('TokenType', 'Access')
                ->where('TokenExpiry', '>', now())->whereIn('IssuedToAuthenticatable',
                    Authenticatable::query()->select('AuthenticatableIdentifier')->where('AuthenticatableType', 'Account'))
                ->distinct()->count('IssuedToAuthenticatable'),
            'update_logs' => $query->orderByDesc('UpdatedAt')->limit(100)->get(['AuthenticatableUpdateLogIdentifier', 'AuthenticatableIdentifier', 'UpdateMadeBy', 'UpdatedTable', 'UpdatedField', 'UpdatedAt']),
        ]);
    }

    public function createUpdateLog(Request $request): JsonResponse
    {
        return response()->json([
            'status' => 'not_implemented',
        ], 501);
    }

    public function updateUpdateLog(Request $request): JsonResponse
    {
        return response()->json([
            'status' => 'not_implemented',
        ], 501);
    }

    public function deleteUpdateLog(Request $request): JsonResponse
    {
        return response()->json([
            'status' => 'not_implemented',
        ], 501);
    }

    public function lookupIssuedTokens(Request $request): JsonResponse
    {
        $input = $request->validate([
            'authenticatable_identifier' => ['required', 'uuid'],
            'page' => ['sometimes', 'integer', 'min:1'],
            'per_page' => ['sometimes', 'integer', 'between:1,100'],
        ]);
        $tokens = IssuedToken::query()
            ->where('TokenType', 'Access')
            ->where('IssuedToAuthenticatable', $input['authenticatable_identifier'])
            ->orderByDesc('IssuedAt')
            ->orderBy('IssuedTokenJTI')
            ->paginate($input['per_page'] ?? 20, [
                'IssuedTokenJTI', 'IssuedToAuthenticatable', 'TokenType', 'TokenState', 'IssuedAt', 'TokenExpiry',
            ], 'page', $input['page'] ?? 1);

        return response()->json([
            'issued_tokens' => $tokens->items(),
            'pagination' => ['page' => $tokens->currentPage(), 'per_page' => $tokens->perPage(), 'total' => $tokens->total()],
        ]);
    }

    #[FieldAccess('jti', 'WX')]
    public function revokeIssuedToken(Request $request): JsonResponse
    {
        $input = $request->validate(['jti' => ['required', 'string', 'max:128']]);
        $token = IssuedToken::query()->where('TokenType', 'Access')->find($input['jti'], ['IssuedTokenJTI']);
        $revoked = $token !== null && $token->getKey() === $input['jti'];
        if ($revoked) {
            IssuedToken::query()->where('TokenType', 'Access')->whereKey($token->getKey())->update(['TokenState' => 'Revoked']);
        }

        return response()->json([
            'status' => $revoked ? 'revoked' : 'not_found',
        ], $revoked ? 200 : 404);
    }

    public function revokeAllIssuedTokens(Request $request): JsonResponse
    {
        $input = $request->validate(['authenticatable_identifier' => ['required', 'uuid']]);
        IssuedToken::query()
            ->where('TokenType', 'Access')
            ->where('IssuedToAuthenticatable', $input['authenticatable_identifier'])
            ->where('TokenState', '!=', 'Revoked')
            ->update(['TokenState' => 'Revoked']);

        return response()->json([
            'status' => 'revoked_all',
        ]);
    }

    private function resolveBearerPayload(Request $request): array
    {
        $payload = $request->attributes->get('bearer_payload');
        abort_unless(is_array($payload) && is_string($payload['jti'] ?? null) && $payload['jti'] !== ''
            && ($payload['token_use'] ?? null) !== IssuedToken::WORKLOAD_USE, 401);

        return $payload;
    }

    private function revokeIssuedTokenByJti(?string $jti): bool
    {
        if (! is_string($jti) || $jti === '') {
            return false;
        }

        $issuedToken = IssuedToken::query()->find($jti);
        if (! $issuedToken || $issuedToken->isWorkload()) {
            return false;
        }

        $issuedToken->TokenState = 'Revoked';
        $issuedToken->save();

        return true;
    }
}
