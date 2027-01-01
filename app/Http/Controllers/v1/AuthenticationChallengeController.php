<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Http\Requests\v1\CompletePasswordResetRequest;
use App\Http\Requests\v1\ExchangeAuthenticationCodeRequest;
use App\Http\Requests\v1\RequestPasswordResetRequest;
use App\Http\Requests\v1\StartAuthenticationChallengeRequest;
use App\Http\Requests\v1\SubmitAuthenticationChallengeStepRequest;
use App\Models\Authentication\OAuthClient;
use App\Services\Authentication\AuthenticationChallengeService;
use App\Services\Authentication\PasswordResetService;
use App\Services\Authentication\ProviderVerificationUnavailable;
use App\Services\Authentication\SendPasswordRecoveryEmail;
use App\Services\Identity\EmailAddressRegistry;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Bus;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Throwable;

class AuthenticationChallengeController extends Controller
{
    public function __construct(private AuthenticationChallengeService $challengeService) {}

    public function start(StartAuthenticationChallengeRequest $request): JsonResponse
    {
        $validated = $request->validated();
        $result = $this->challengeService->start(
            $validated['provider_id'] ?? null,
            $validated['identifier'],
            $validated['client_id'],
            $request->ip(),
            $request->userAgent(),
            $validated['oauth_grant_request_id'] ?? null,
        );

        return response()->json($result['body'], $result['status'], $result['headers']);
    }

    public function submit(SubmitAuthenticationChallengeStepRequest $request, string $challengeId, string $stepId): JsonResponse
    {
        $validated = $request->validated();
        $result = $this->challengeService->submit(
            $challengeId,
            $stepId,
            $validated['client_id'],
            $validated['submission_nonce'],
            $validated['provider']['fields'] ?? $validated['fields'],
            $request->ip(),
            $request->userAgent(),
            $validated['provider']['id'] ?? null,
        );

        return response()->json($result['body'], $result['status'], $result['headers']);
    }

    public function exchange(ExchangeAuthenticationCodeRequest $request): JsonResponse
    {
        $validated = $request->validated();
        if ($validated['grant_type'] !== 'authorization_code') {
            $result = $this->challengeService->renewPortalAccess(
                $validated['refresh_token'], $validated['client_id'], $validated['client_secret'],
                $validated['grant_type'] === 'portal_revoke',
                $request->boolean('include_account_access'),
                $validated['operator'] ?? null,
            );

            return response()->json($result['body'], $result['status'], $result['headers']);
        }

        $result = $this->challengeService->exchange(
            $validated['code'],
            $validated['client_id'],
            $validated['client_secret'],
            $request->boolean('include_portal_access'),
            $request->boolean('include_account_access'),
            $request->boolean('include_native_device_approval'),
            $validated['oauth_grant_request_id'] ?? null,
        );

        return response()->json($result['body'], $result['status'], $result['headers']);
    }

    public function requestReset(RequestPasswordResetRequest $request, PasswordResetService $recovery, EmailAddressRegistry $emails): JsonResponse
    {
        $client = $this->trustedRecoveryClient($request, $recovery);
        if ($client === null) {
            return $this->unauthorizedRecovery();
        }

        $key = $emails->canonicalKey($request->validated('email'));
        if ($key !== null && Cache::add('nova-password-recovery:'.$key, true, 60)) {
            try {
                if (config('queue.default') === 'sync') {
                    return $this->recoveryUnavailable();
                }
                Bus::dispatch(new SendPasswordRecoveryEmail($key, $client, now()->timestamp));
            } catch (Throwable) {
                Log::warning('Nova ID password recovery could not be queued.');

                return $this->recoveryUnavailable();
            }
        }

        return response()->json(['status' => 'accepted'], 202, ['Cache-Control' => 'no-store']);
    }

    public function completeReset(CompletePasswordResetRequest $request, PasswordResetService $recovery): JsonResponse
    {
        $client = $this->trustedRecoveryClient($request, $recovery);
        if ($client === null) {
            return $this->unauthorizedRecovery();
        }
        try {
            $completed = $recovery->complete($client, $request->validated('token'), $request->validated('password'));
        } catch (ProviderVerificationUnavailable) {
            return $this->recoveryUnavailable();
        }
        if (! $completed) {
            return response()->json(['error' => ['code' => 'auth.invalid_reset_link']], 422, ['Cache-Control' => 'no-store']);
        }

        return response()->json(['status' => 'reset'], 200, ['Cache-Control' => 'no-store']);
    }

    private function trustedRecoveryClient(Request $request, PasswordResetService $recovery): ?string
    {
        $id = $request->getUser();
        $secret = $request->getPassword();
        if (! $recovery->enabled() || ! is_string($id) || ! Str::isUuid($id) || ! is_string($secret)
            || $secret === '' || strlen($secret) > 1024 || $recovery->callback($id) === null) {
            return null;
        }

        $client = OAuthClient::query()->where('IsActive', true)->find($id);

        return $client?->getKey() === $id && ! $client->isSyntheticProbe() && Hash::check($secret, $client->ClientSecretHash) ? $id : null;
    }

    private function unauthorizedRecovery(): JsonResponse
    {
        return response()->json(['error' => ['code' => 'auth.invalid_client']], 401, [
            'Cache-Control' => 'no-store', 'WWW-Authenticate' => 'Basic realm="oauth"',
        ]);
    }

    private function recoveryUnavailable(): JsonResponse
    {
        return response()->json(['error' => ['code' => 'auth.provider_unavailable']], 503, ['Cache-Control' => 'no-store']);
    }
}
