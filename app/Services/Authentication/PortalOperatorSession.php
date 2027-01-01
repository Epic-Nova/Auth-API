<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\IssuedToken;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use SensitiveParameter;

/** One explicitly approved browser window per confidential portal refresh session. */
final class PortalOperatorSession
{
    private const int WINDOW = 3600;

    public function __construct(
        private NativeDeviceAuthorization $devices,
        private PortalAccountAccess $portal,
        private NativeOperatorAccess $operator,
    ) {}

    // Called inside the same refresh-session lock as logout. Only the authenticated
    // portal receives the result. A normal portal refresh cannot start this flow.
    public function exchange(#[SensitiveParameter] array &$state, Authenticatable $identity, #[SensitiveParameter] array $input): ?array
    {
        $now = now()->timestamp;
        $subject = $identity->getKey();
        $profile = $state['profile_id'] ?? null;
        $handle = hash('sha256', $input['handle']);
        $window = $state['operator'] ?? null;

        if ($input['action'] === 'open') {
            $approval = $this->devices->consumePortalApproval($input['device_code'], $input['code_verifier']);
            if (($approval['client_id'] ?? null) !== $state['client_id']
                || ($approval['sub'] ?? null) !== ['authenticatable_id:'.$subject, 'account_id:'.$subject]
                || ($approval['CurrentProfile'] ?? null) !== $profile
                || ! in_array(NetworkApplicationOwnership::ROLE, $approval['Roles'] ?? [], true)) {
                return null;
            }
            $this->close($state);
            $window = ['handle' => $handle, 'until' => min($now + self::WINDOW, $state['expires_at']),
                'Roles' => $approval['Roles'], 'Permissions' => $approval['Permissions']];
        } elseif (! $window || ! hash_equals($window['handle'], $handle)) {
            return null;
        } elseif ($input['action'] === 'close') {
            $this->close($state);

            return ['closed' => true];
        }

        // Never grow the original scope on renewal. New privileges require approval.
        foreach ($this->portal->privileges($identity) as $key => $current) {
            $window[$key] = array_values(array_intersect($window[$key], $current));
        }
        if ($window['until'] <= $now || ! in_array(NetworkApplicationOwnership::ROLE, $window['Roles'], true)) {
            $this->close($state);

            return null;
        }

        return DB::connection('AuthConnection')->transaction(function () use (&$state, $window, $subject, $profile, $now): ?array {
            if (isset($window['jti'])) {
                $previous = IssuedToken::query()->where('IssuedToAuthenticatable', $subject)
                    ->where('TokenType', 'Access')->lockForUpdate()->find($window['jti']);
                if (! $previous || $previous->TokenState !== 'Active') {
                    $this->close($state);

                    return null;
                }
                $expires = $previous->TokenExpiry->timestamp;
                // Concurrent tabs may arrive with the same old session snapshot.
                if ($expires > $now + 60 || ($expires >= $window['until'] && $expires > $now)) {
                    return ['access_token' => Crypt::decryptString($window['sealed']), 'token_type' => 'Bearer',
                        'expires_in' => $expires - $now, 'approved_until' => $window['until']];
                }
                // A download already in flight or an outstanding confirmation in a
                // second tab still needs its original jti. Never extend that token.
                unset($window['finishing']);
                if ($expires > $now) {
                    $window['finishing'] = $window['jti'];
                } else {
                    $previous->update(['TokenState' => 'Revoked']);
                }
            }

            $claims = ['Roles' => $window['Roles'], 'Permissions' => $window['Permissions']];
            if ($profile !== null) {
                $claims['CurrentProfile'] = $profile;
            }
            $window['jti'] = (string) Str::uuid();
            $grant = $this->operator->issueBound($subject, $claims, $window['jti'], $window['until']);
            $window['sealed'] = Crypt::encryptString($grant['access_token']);
            $state['operator'] = $window;

            return $grant + ['approved_until' => $window['until']];
        });
    }

    public function close(#[SensitiveParameter] array &$state): void
    {
        if (isset($state['operator']['jti'])) {
            $ids = array_filter([$state['operator']['jti'], $state['operator']['finishing'] ?? null]);
            IssuedToken::query()->whereKey($ids)
                ->where('IssuedToAuthenticatable', $state['authenticatable_identifier'])
                ->where('TokenType', 'Access')->where('TokenState', 'Active')->update(['TokenState' => 'Revoked']);
        }
        unset($state['operator']);
    }
}
