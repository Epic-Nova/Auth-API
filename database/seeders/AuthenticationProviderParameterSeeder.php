<?php

namespace Database\Seeders;

use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\AuthenticationProviderParameter;
use App\Services\Authentication\ProviderVerificationClient;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

class AuthenticationProviderParameterSeeder extends Seeder
{
    /**
     * Run the database seeds.
     */
    public function run(): void
    {
        $packages = config('authentication-providers.hosted_packages', []);
        if ($packages === []) {
            return;
        }
        $selected = [ProviderVerificationClient::PASSWORD, ProviderVerificationClient::TOTP];
        DB::connection('AuthConnection')->transaction(function () use ($packages, $selected): void {
            foreach ($selected as $identifier) {
                $steps = $packages[$identifier]['contract']['steps'] ?? [];
                if (! is_array($steps) || $steps === []) {
                    continue;
                }
                $provider = AuthenticationProvider::query()->where('ProviderFriendlyIdentifier', $identifier)->lockForUpdate()->first();
                if ($provider === null || $provider->ProviderFriendlyIdentifier !== $identifier) {
                    continue;
                }
                foreach ($steps as $step) {
                    foreach (($step['fields'] ?? []) as $field) {
                        if (! is_array($field) || ! is_string($field['id'] ?? null)
                            || preg_match('/\A[a-z][a-z0-9_]{0,63}\z/', $field['id']) !== 1 || ! is_bool($field['required'] ?? null)) {
                            continue;
                        }
                        AuthenticationProviderParameter::query()->firstOrCreate([
                            'AuthenticationProviderIdentifier' => $provider->getKey(),
                            'ParameterName' => $field['id'],
                        ], [
                            'AuthenticationProviderParameterIdentifier' => (string) Str::ulid(),
                            'AttachableDataName' => null,
                            'bIsParameterRequired' => $field['required'],
                            'ParameterForType' => 'Authenticator',
                            'ParameterStoreIn' => 'Body',
                        ]);
                    }
                }
            }
        });
    }
}
