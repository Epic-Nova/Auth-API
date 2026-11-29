<?php

use App\Models\Authentication\AuthenticationProvider;
use App\Services\Authentication\LoginFactorPolicy;
use App\Services\Authentication\ProviderVerificationClient;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

beforeEach(function (): void {
    config(['database.connections.AuthConnection' => ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true]]);
    DB::purge('AuthConnection');
    DB::usingConnection('AuthConnection', function (): void {
        foreach ([
            '2026_05_18_230606_create_authenticatable_table.php',
            '2026_05_18_230610_create_authentication_providers_table.php',
        ] as $migration) {
            (require database_path('migrations/AuthConnection/'.$migration))->up();
        }
    });
    $this->factorMigration = require database_path('migrations/AuthConnection/2026_11_29_000002_add_login_factor_policy_to_authentication_providers.php');
});

function createLoginFactor(string $id, array $attributes = []): AuthenticationProvider
{
    return AuthenticationProvider::factory()->create([
        'AuthenticationProviderIdentifier' => (string) Str::ulid(),
        'ProviderFriendlyIdentifier' => $id,
        'ProviderDescription' => 'Test provider',
        'ProviderState' => 'PublicAvailable',
        'bCanUserLoginWithProvider' => true,
        ...$attributes,
    ]);
}

test('migration classifies known existing providers and preserves the operator enablement', function (): void {
    $password = createLoginFactor(ProviderVerificationClient::PASSWORD);
    $totp = createLoginFactor(ProviderVerificationClient::TOTP, ['bCanUserLoginWithProvider' => false]);
    $other = createLoginFactor('com.epicnova.authentication_provider.unclassified');
    $this->factorMigration->up();

    $policy = app(LoginFactorPolicy::class);
    expect($password->fresh()->LoginFactorStage)->toBe('Primary')
        ->and($password->fresh()->LoginFactorChannel)->toBe('Password')
        ->and($totp->fresh()->LoginFactorStage)->toBe('Secondary')
        ->and($totp->fresh()->LoginFactorChannel)->toBe('Authenticator')
        ->and($totp->fresh()->bCanUserLoginWithProvider)->toBeFalse()
        ->and($other->fresh()->LoginFactorStage)->toBeNull()
        ->and($policy->isPrimary($password->ProviderFriendlyIdentifier))->toBeTrue()
        ->and($policy->canFollow($password->ProviderFriendlyIdentifier, $totp->ProviderFriendlyIdentifier))->toBeFalse()
        ->and($policy->isPrimary($other->ProviderFriendlyIdentifier))->toBeFalse();

    $totp->update(['bCanUserLoginWithProvider' => true]);
    expect($policy->canFollow($password->ProviderFriendlyIdentifier, $totp->ProviderFriendlyIdentifier))->toBeTrue()
        ->and($policy->isPrimary($totp->ProviderFriendlyIdentifier))->toBeFalse();
    $totp->update(['LoginFactorStage' => 'Primary', 'LoginFactorChannel' => 'Email']);
    expect($policy->isPrimary($totp->ProviderFriendlyIdentifier))->toBeFalse();

    $this->factorMigration->down();
    expect(Schema::connection('AuthConnection')->hasColumn('AuthenticationProviders', 'LoginFactorStage'))->toBeFalse()
        ->and(Schema::connection('AuthConnection')->hasColumn('AuthenticationProviders', 'LoginFactorChannel'))->toBeFalse()
        ->and(AuthenticationProvider::query()->count())->toBe(3);
});

test('requires a distinct enabled secondary channel after an eligible primary', function (string $channel, string $otherChannel): void {
    $this->factorMigration->up();
    $primary = createLoginFactor('com.epicnova.authentication_provider.first', ['LoginFactorStage' => 'Primary', 'LoginFactorChannel' => $channel]);
    $sameChannel = createLoginFactor('com.epicnova.authentication_provider.same', ['LoginFactorStage' => 'Secondary', 'LoginFactorChannel' => $channel]);
    $second = createLoginFactor('com.epicnova.authentication_provider.second', ['LoginFactorStage' => 'Secondary', 'LoginFactorChannel' => $otherChannel]);
    $appOnly = createLoginFactor('com.epicnova.authentication_provider.app', ['LoginFactorStage' => 'Primary', 'LoginFactorChannel' => 'Authenticator']);
    $policy = app(LoginFactorPolicy::class);
    $primaryId = $primary->ProviderFriendlyIdentifier;
    $secondaryId = $second->ProviderFriendlyIdentifier;

    expect($policy->isPrimary($primaryId))->toBeTrue()
        ->and($policy->isPrimary($secondaryId))->toBeFalse()
        ->and($policy->isPrimary($appOnly->ProviderFriendlyIdentifier))->toBeFalse()
        ->and($policy->canFollow($primaryId, $primaryId))->toBeFalse()
        ->and($policy->canFollow($primaryId, $sameChannel->ProviderFriendlyIdentifier))->toBeFalse()
        ->and($policy->canFollow($primaryId, $secondaryId))->toBeTrue()
        ->and($policy->canFollow($secondaryId, $primaryId))->toBeFalse()
        ->and($policy->canFollow($primaryId, 'com.epicnova.authentication_provider.unknown'))->toBeFalse();

    $second->update(['ProviderState' => 'UnderReview']);
    expect($policy->canFollow($primaryId, $secondaryId))->toBeFalse();
    $second->update(['ProviderState' => 'PublicAvailable']);
    $primary->update(['bCanUserLoginWithProvider' => false]);
    expect($policy->canFollow($primaryId, $secondaryId))->toBeFalse();
})->with([
    'email pass' => ['Email', 'Authenticator'],
    'sms pass' => ['SMS', 'Email'],
]);
