<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Models\Authentication\OAuthClient;
use App\Services\Authentication\AccountSettingsAccess;
use App\Services\Authentication\LoginFactorPolicy;
use App\Services\Authentication\LoginProfileSelection;
use App\Services\Authentication\NativeDeviceApprovalAccess;
use App\Services\Authentication\ProviderCredentialAttachments;
use App\Services\Authentication\ProviderVerificationClient;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Throwable;

final class NativeDeviceSessionApprovalController extends Controller
{
    public function __invoke(
        Request $request,
        AccountSettingsAccess $sessions,
        NativeDeviceApprovalAccess $approval,
        LoginProfileSelection $profiles,
        LoginFactorPolicy $factors,
        ProviderCredentialAttachments $credentials,
        ProviderVerificationClient $verifier,
    ): JsonResponse {
        $clientId = $request->getUser();
        $secret = $request->getPassword();
        $client = is_string($clientId) && Str::isUuid($clientId) ? OAuthClient::query()->find($clientId) : null;
        abort_unless($client && $approval->allows($client) && is_string($secret) && strlen($secret) <= 1024
            && Hash::check($secret, $client->ClientSecretHash), 401);
        abort_unless($request->isJson() && strlen($request->getContent()) <= 1024, 422);
        $input = $request->validate([
            'account_session' => ['required', 'string', 'max:128'],
            'profile_id' => ['nullable', 'ulid'],
            'code' => ['sometimes', 'string', 'regex:/\A[0-9]{6}\z/'],
        ]);
        $session = $sessions->resolve($input['account_session'], allowDeviceProof: true);
        abort_unless(hash_equals($clientId, $session['client']), 401);
        $account = $session['account'];
        $profile = isset($input['profile_id']) ? $profiles->find($account->getKey(), $input['profile_id']) : null;
        abort_if($profile === null && (isset($input['profile_id']) || $profiles->hasEligibleProfiles($account->getKey())), 401);
        $attachment = $account->attachedAuthenticationProviders()->where('ProviderState', 'Verified')
            ->whereHas('authenticationProvider', fn ($provider) => $provider->where('LoginFactorStage', 'Secondary')
                ->orWhere('ProviderFriendlyIdentifier', ProviderVerificationClient::TOTP))
            ->with('authenticationProvider')->first();
        if ($attachment !== null) {
            $id = $attachment->authenticationProvider?->ProviderFriendlyIdentifier;
            abort_unless($id === ProviderVerificationClient::TOTP && $factors->canFollow(ProviderVerificationClient::PASSWORD, $id), 503);
            if (! isset($input['code'])) {
                return $this->result(['status' => 'mfa_required', 'provider' => $id]);
            }
            $key = 'native-device-approval-factor:'.$account->getKey();
            if (RateLimiter::hit($key, 60) > 5) {
                RateLimiter::decrement($key, 60);

                return $this->result(['status' => 'retry_later'], 429)->header('Retry-After', (string) RateLimiter::availableIn($key));
            }
            $credential = $credentials->read($attachment);
            abort_if($credential === null, 503);
            try {
                $decision = $verifier->verifyCredential($id, $credential['document'], ['code' => $input['code']]);
            } catch (Throwable) {
                abort(503);
            }
            if (! $decision['verified'] || $decision['replacement_document'] === null
                || now()->timestamp >= $session['expires']
                || ! $credentials->replace($attachment, $credential['revision'], $decision['replacement_document'])) {
                return $this->result(['status' => 'invalid_code'], 422);
            }
        }

        return $this->result(['native_device_approval' => $approval->issue($account->authenticatable, $client, $profile)]);
    }

    private function result(array $body, int $status = 200): JsonResponse
    {
        return response()->json($body, $status, ['Cache-Control' => 'no-store']);
    }
}
