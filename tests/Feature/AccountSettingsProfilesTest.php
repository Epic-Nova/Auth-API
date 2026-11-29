<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Profile;
use App\Services\Authentication\AccountSettingsAccess;
use App\Services\Authentication\LoginFactorPolicy;
use App\Services\Authentication\ProviderCredentialAttachments;
use App\Services\Authentication\ProviderVerificationClient;
use App\Services\Identity\EmailAddressRegistry;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

const SETTINGS_PROFILES_PATH = '/api/v1/account/settings/profiles';

beforeEach(function (): void {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'app.key' => 'base64:'.base64_encode(random_bytes(32)),
        'cache.default' => 'array',
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
    ]);

    Schema::create('AttachableData', function (Blueprint $table): void {
        $table->string('AttachableDataName')->primary();
        $table->string('AttachableDataCategory')->nullable();
        $table->text('AttachableDataDescription')->nullable();
        $table->string('AttachableForType');
        $table->string('AccessType');
        $table->boolean('bCanHaveMultiple')->default(true);
        $table->integer('MaxAllowedCharacters')->default(128);
    });

    foreach ([
        '2026_05_18_230606_create_authenticatable_table.php',
        '2026_05_18_230608_create_accounts_table.php',
        '2026_05_18_230609_create_profiles_table.php',
        '2026_05_18_230610_create_authentication_providers_table.php',
        '2026_05_18_230611_create_attached_authentication_providers_table.php',
        '2026_05_18_230616_create_attached_data_table.php',
        '2026_05_18_230617_create_temporarily_attached_data_table.php',
        '2026_07_23_000001_create_oauth_clients_table.php',
        '2026_11_02_184811_create_email_identities_table.php',
        '2026_11_02_184813_add_account_email_attachment.php',
        '2026_11_29_000002_add_login_factor_policy_to_authentication_providers.php',
        '2026_11_29_020000_add_authentication_challenge_progress_to_temporarily_attached_data.php',
        '2026_11_29_030000_move_provider_credentials_to_attached_data.php',
        '2026_11_29_050000_add_account_settings_temporary_attachments.php',
    ] as $migration) {
        (require database_path('migrations/AuthConnection/'.$migration))->up();
    }
    Schema::table('Accounts', fn (Blueprint $table) => $table->unique('AccountIdentifier'));
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_23065[78]*_table.php')) as $migration) {
            (require $migration)->up();
        }
    });

    $this->settingsAccount = settingsProfileAccount();
    app(EmailAddressRegistry::class)->addVerifiedEmail($this->settingsAccount->getKey(), 'settings-profile-owner@example.test', now());
    $client = OAuthClient::query()->create([
        'OAuthClientIdentifier' => (string) Str::uuid(),
        'ClientName' => 'Account settings profile fixture',
        'ClientSecretHash' => Hash::make(Str::random(32)),
        'AllowedScopes' => [],
        'AllowedAudiences' => [],
    ]);
    config(['authentication-providers.account_settings.client_ids' => [$client->getKey()]]);
    $providerId = ProviderVerificationClient::PASSWORD;
    $provider = AuthenticationProvider::factory()->create([
        'AuthenticationProviderIdentifier' => (string) Str::ulid(),
        'ProviderFriendlyIdentifier' => $providerId,
        'ProviderDescription' => 'Settings credential fixture',
        'ProviderState' => 'PublicAvailable',
        'bCanUserLoginWithProvider' => true,
    ] + LoginFactorPolicy::defaultAttributes($providerId));
    $enrollment = AttachedAuthenticationProvider::query()->create([
        'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(),
        'AuthenticatableIdentifier' => $this->settingsAccount->getKey(),
        'AuthenticationProviderIdentifier' => $provider->getKey(),
        'ProviderState' => 'Verified',
    ]);

    $credentials = app(ProviderCredentialAttachments::class);
    expect($credentials->replace($enrollment, null, '{"version":1}'))->toBeTrue();
    $this->settingsAccessToken = app(AccountSettingsAccess::class)->issue(
        $this->settingsAccount->getKey(), $client, $enrollment->getKey(), $credentials->read($enrollment)['revision'],
    )['access_token'];
});

function settingsProfileAccount(): Account
{
    $identifier = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $identifier, 'AuthenticatableType' => 'Account']);

    return Account::query()->create(['AccountIdentifier' => $identifier, 'Region' => 'Europe']);
}

test('an account settings session can manage its own profiles with private defaults', function (): void {
    $initial = $this->withToken($this->settingsAccessToken)->getJson(SETTINGS_PROFILES_PATH)
        ->assertOk()->assertExactJson(['profiles' => [], 'canCreate' => true]);
    expect($initial->headers->get('Cache-Control'))->toContain('no-store');
    $id = $this->postJson(SETTINGS_PROFILES_PATH, ['name' => 'Studio', 'hashtag' => 'aB09'])
        ->assertCreated()->assertJsonPath('profile.displayName', 'Studio')->assertJsonPath('profile.status', 'Active')
        ->assertJsonPath('profile.hashtag', 'aB09')->assertJsonPath('profile.canUpdate', true)->assertJsonPath('profile.canDelete', true)
        ->json('profile.id');

    $profile = Profile::query()->findOrFail($id);
    expect($profile->AccountIdentifier)->toBe($this->settingsAccount->getKey())
        ->and($profile->bIsProfilePublic)->toBeFalse()
        ->and($profile->bIsProfileSearchable)->toBeFalse()
        ->and($profile->bIsProfileVerified)->toBeFalse();

    $this->patchJson(SETTINGS_PROFILES_PATH.'/'.$id, ['displayName' => 'Studio profile'])
        ->assertOk()->assertJsonPath('profile.displayName', 'Studio profile')->assertJsonPath('profile.name', 'Studio');
    $this->getJson(SETTINGS_PROFILES_PATH)->assertOk()->assertJsonCount(1, 'profiles')
        ->assertJsonPath('profiles.0.displayName', 'Studio profile');
    $this->deleteJson(SETTINGS_PROFILES_PATH.'/'.$id)->assertOk()->assertExactJson(['removed' => true]);
    $this->getJson(SETTINGS_PROFILES_PATH)->assertOk()->assertJsonCount(0, 'profiles');
    $this->patchJson(SETTINGS_PROFILES_PATH.'/'.$id, ['displayName' => 'Deleted'])->assertNotFound();
    expect(Profile::withTrashed()->findOrFail($id)->trashed())->toBeTrue();
});

test('profile settings reject foreign profiles, permission flags, and stale settings sessions', function (): void {
    $other = settingsProfileAccount();
    $foreign = Profile::query()->create([
        'ProfileIdentifier' => (string) Str::ulid(),
        'AccountIdentifier' => $other->getKey(),
        'ProfileName' => 'Foreign',
        'ProfileHashtagIdentifier' => '0001',
        'ProfileNickname' => 'Another profile',
    ]);

    $this->getJson(SETTINGS_PROFILES_PATH)->assertUnauthorized();
    $this->postJson(SETTINGS_PROFILES_PATH, [])->assertUnauthorized();
    $this->withToken($this->settingsAccessToken)->getJson(SETTINGS_PROFILES_PATH.'?account_identifier='.$other->getKey())
        ->assertOk()->assertJsonCount(0, 'profiles');
    $this->patchJson(SETTINGS_PROFILES_PATH.'/'.$foreign->getKey(), ['displayName' => 'Foreign attempt'])->assertNotFound();
    $this->deleteJson(SETTINGS_PROFILES_PATH.'/'.$foreign->getKey())->assertNotFound();
    expect($foreign->fresh()->ProfileNickname)->toBe('Another profile');

    $this->postJson(SETTINGS_PROFILES_PATH, ['name' => 'Studio', 'hashtag' => '0001', 'account_identifier' => $other->getKey()])
        ->assertUnprocessable();
    $this->postJson(SETTINGS_PROFILES_PATH, ['name' => 'Studio', 'hashtag' => 'invalid'])->assertUnprocessable();
    $own = Profile::query()->create([
        'ProfileIdentifier' => (string) Str::ulid(),
        'AccountIdentifier' => $this->settingsAccount->getKey(),
        'ProfileName' => 'Locked deletion',
        'ProfileHashtagIdentifier' => '0025',
        'ProfileNickname' => 'Own profile',
        'bIsProfileDeletable' => false,
    ]);
    $this->getJson(SETTINGS_PROFILES_PATH)->assertOk()->assertJsonPath('profiles.0.canDelete', false);
    $this->patchJson(SETTINGS_PROFILES_PATH.'/'.$own->getKey(), ['is_verified' => true])->assertUnprocessable();
    $this->deleteJson(SETTINGS_PROFILES_PATH.'/'.$own->getKey())->assertForbidden();
    $this->settingsAccount->update(['ClosedAt' => now()]);
    $this->getJson(SETTINGS_PROFILES_PATH)->assertUnauthorized();
});
