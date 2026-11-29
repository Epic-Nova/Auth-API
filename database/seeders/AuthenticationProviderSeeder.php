<?php

namespace Database\Seeders;

use App\Models\Authentication\AuthenticationProvider;
use App\Services\Authentication\LoginFactorPolicy;
use App\Services\Authentication\ProviderVerificationClient;
use Illuminate\Database\Seeder;
use Illuminate\Support\Str;

class AuthenticationProviderSeeder extends Seeder
{
    /**
     * Run the database seeds.
     */
    public function run(): void
    {
        $packages = config('authentication-providers.hosted_packages', []);
        $definitions = [
            ProviderVerificationClient::PASSWORD => 'Hosted Nova ID Password Provider.',
            ProviderVerificationClient::TOTP => 'Hosted Nova ID time-based second-factor provider.',
        ];
        foreach ($definitions as $identifier => $description) {
            if (! isset($packages[$identifier]['contract'])) {
                continue;
            }
            $defaults = LoginFactorPolicy::defaultAttributes($identifier);
            $provider = AuthenticationProvider::query()->firstOrCreate([
                'ProviderFriendlyIdentifier' => $identifier,
            ], [
                'AuthenticationProviderIdentifier' => (string) Str::ulid(),
                'ProviderDescription' => $description,
                'ProviderLocation' => 'Remote',
                'ProviderState' => 'PublicAvailable',
                'bCanUserLoginWithProvider' => true,
                ...$defaults,
            ]);
            if (! $provider->wasRecentlyCreated) {
                AuthenticationProvider::query()
                    ->whereKey($provider->getKey())
                    ->whereNull('LoginFactorStage')
                    ->whereNull('LoginFactorChannel')
                    ->update($defaults);
            }
        }
    }
}
