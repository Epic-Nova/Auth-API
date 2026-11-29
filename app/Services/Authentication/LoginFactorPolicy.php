<?php

namespace App\Services\Authentication;

use App\Models\Authentication\AuthenticationProvider;
use Illuminate\Database\Eloquent\Collection;

final class LoginFactorPolicy
{
    private const array FACTORS = [
        ProviderVerificationClient::PASSWORD => ['LoginFactorStage' => 'Primary', 'LoginFactorChannel' => 'Password'],
        ProviderVerificationClient::TOTP => ['LoginFactorStage' => 'Secondary', 'LoginFactorChannel' => 'Authenticator'],
    ];

    /** @return array{LoginFactorStage?: string, LoginFactorChannel?: string} */
    public static function defaultAttributes(string $providerId): array
    {
        return self::FACTORS[$providerId] ?? [];
    }

    public function isPrimary(string $id): bool
    {
        return $this->isPrimaryFactor($this->enabledFactors([$id])->get($id));
    }

    public function canFollow(string $primary, string $secondary): bool
    {
        if ($primary === $secondary) {
            return false;
        }

        $factors = $this->enabledFactors([$primary, $secondary]);
        $first = $factors->get($primary);
        $second = $factors->get($secondary);

        return $this->isPrimaryFactor($first)
            && $second?->LoginFactorStage === 'Secondary'
            && $first->LoginFactorChannel !== $second->LoginFactorChannel;
    }

    /**
     * @param  list<string>  $ids
     * @return Collection<string, AuthenticationProvider>
     */
    private function enabledFactors(array $ids): Collection
    {
        return AuthenticationProvider::query()
            ->whereIn('ProviderFriendlyIdentifier', $ids)
            ->where('ProviderState', 'PublicAvailable')
            ->where('bCanUserLoginWithProvider', true)
            ->whereIn('LoginFactorStage', ['Primary', 'Secondary'])
            ->whereIn('LoginFactorChannel', ['Password', 'Email', 'SMS', 'Authenticator'])
            ->get(['ProviderFriendlyIdentifier', 'LoginFactorStage', 'LoginFactorChannel'])
            ->filter(static function (AuthenticationProvider $provider): bool {
                $defaults = self::defaultAttributes($provider->ProviderFriendlyIdentifier);

                return $defaults === [] || (
                    $provider->LoginFactorStage === $defaults['LoginFactorStage']
                    && $provider->LoginFactorChannel === $defaults['LoginFactorChannel']
                );
            })
            ->keyBy('ProviderFriendlyIdentifier');
    }

    private function isPrimaryFactor(?AuthenticationProvider $provider): bool
    {
        return $provider?->LoginFactorStage === 'Primary'
            && $provider->LoginFactorChannel !== 'Authenticator';
    }
}
