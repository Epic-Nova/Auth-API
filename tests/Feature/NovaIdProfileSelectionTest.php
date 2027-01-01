<?php

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\AuthenticationProvider;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\OAuthClient;
use App\Models\Authentication\Profile;
use App\Services\Authentication\LoginFactorPolicy;
use App\Services\Authentication\PortalAccountAccess;
use App\Services\Authentication\ProviderCredentialAttachments;
use App\Services\Authentication\ProviderVerificationClient;
use App\Services\BearerTokenService;
use App\Services\Identity\EmailAddressRegistry;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Jose\Component\KeyManagement\JWKFactory;

beforeEach(function (): void {
    $database = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    $release = json_decode(file_get_contents(base_path('tests/Fixtures/hosted-provider-contracts.json')), true, flags: JSON_THROW_ON_ERROR);
    $contracts = array_column($release['providers'], 'contract', 'provider_id');
    $this->gatewayCredentialFile = tempnam(sys_get_temp_dir(), 'nova-profile-verifier');
    file_put_contents($this->gatewayCredentialFile, Str::random(43));

    config([
        'app.key' => 'base64:'.base64_encode(random_bytes(32)),
        'cache.default' => 'array',
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => $database,
        'database.connections.RestrictionsConnection' => $database,
        'authentication-providers.experience.sign_in.enabled' => true,
        'authentication-providers.gateway.origin' => 'https://gateway.fixture',
        'authentication-providers.gateway.token_file' => $this->gatewayCredentialFile,
        'authentication-providers.providers' => $contracts,
        'authentication-providers.authorization_code.expires_in_seconds' => 60,
        'authentication-providers.security.challenge.expires_in_seconds' => 900,
        'authentication-providers.security.rate_limit.attempts' => 5,
    ]);

    Schema::connection('AuthConnection')->create('AttachableData', function (Blueprint $table): void {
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
        '2026_05_18_230621_create_issued_tokens_table.php',
        '2026_07_23_000001_create_oauth_clients_table.php',
        '2026_11_02_184811_create_email_identities_table.php',
        '2026_11_02_184813_add_account_email_attachment.php',
        '2026_11_29_000002_add_login_factor_policy_to_authentication_providers.php',
        '2026_11_29_020000_add_authentication_challenge_progress_to_temporarily_attached_data.php',
        '2026_11_29_030000_move_provider_credentials_to_attached_data.php',
    ] as $migration) {
        (require database_path('migrations/AuthConnection/'.$migration))->up();
    }
    Schema::connection('AuthConnection')->table('Accounts', function (Blueprint $table): void {
        $table->unique('AccountIdentifier');
    });
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_23065[78]*_table.php')) as $migration) {
            (require $migration)->up();
        }
    });

    Http::preventStrayRequests();
    Http::fake(['https://gateway.fixture/providers/v1/verify' => function (Request $request) {
        $fields = $request['fields'];
        expect($fields['contract_version'])->toBe('credential.v1');
        $document = json_decode($fields['credential_document'], true);
        if ($request['provider_id'] === ProviderVerificationClient::PASSWORD) {
            $verified = isset($document['password_hash']) && Hash::check($fields['password'], $document['password_hash']);

            return Http::response(['verified' => $verified, 'replacement_document' => null]);
        }

        expect($request['provider_id'])->toBe(ProviderVerificationClient::TOTP);
        $verified = $fields['code'] === '152743';
        $document['last_accepted_timestep'] = intdiv(now()->timestamp, 30);

        return Http::response([
            'verified' => $verified,
            'replacement_document' => $verified ? json_encode($document, JSON_THROW_ON_ERROR) : null,
        ]);
    }]);

    $this->password = Str::random(24);
    $this->email = 'profile-owner@example.test';
    $this->account = profileSelectionAccount();
    app(EmailAddressRegistry::class)->addVerifiedEmail($this->account->getKey(), $this->email, now());
    profileSelectionEnroll($this->account, ProviderVerificationClient::PASSWORD, ['password_hash' => Hash::make($this->password)]);
    $this->clientSecret = Str::random(48);
    $this->client = OAuthClient::query()->create([
        'OAuthClientIdentifier' => (string) Str::uuid(),
        'ClientName' => 'Profile selection fixture',
        'ClientSecretHash' => Hash::make($this->clientSecret),
        'AllowedScopes' => [],
        'AllowedAudiences' => [],
    ]);
});

afterEach(function (): void {
    unlink($this->gatewayCredentialFile);
});

function profileSelectionAccount(): Account
{
    $identifier = (string) Str::uuid();
    Authenticatable::query()->create(['AuthenticatableIdentifier' => $identifier, 'AuthenticatableType' => 'Account']);

    return Account::query()->create(['AccountIdentifier' => $identifier, 'Region' => 'Europe']);
}

function profileSelectionCreate(Account $account, string $name, string $nickname = ''): Profile
{
    return Profile::query()->create([
        'ProfileIdentifier' => (string) Str::ulid(),
        'AccountIdentifier' => $account->getKey(),
        'ProfileName' => $name,
        'ProfileNickname' => $nickname,
        'ProfileHashtagIdentifier' => '0001',
    ]);
}

/** @param array<string, mixed> $data */
function profileSelectionEnroll(Account $account, string $providerId, array $data): void
{
    $provider = AuthenticationProvider::factory()->create([
        'AuthenticationProviderIdentifier' => (string) Str::ulid(),
        'ProviderFriendlyIdentifier' => $providerId,
        'ProviderDescription' => 'Hosted verifier fixture',
        'ProviderState' => 'PublicAvailable',
        'bCanUserLoginWithProvider' => true,
    ] + LoginFactorPolicy::defaultAttributes($providerId));
    $enrollment = AttachedAuthenticationProvider::query()->create([
        'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(),
        'AuthenticatableIdentifier' => $account->getKey(),
        'AuthenticationProviderIdentifier' => $provider->getKey(),
        'ProviderState' => 'Verified',
    ]);
    expect(app(ProviderCredentialAttachments::class)->replace($enrollment, null, json_encode(['version' => 1] + $data, JSON_THROW_ON_ERROR)))
        ->toBeTrue();
}

function profileSelectionStart(): TestResponse
{
    return test()->postJson('/api/v1/authentication/challenges', [
        'client_id' => test()->client->getKey(),
        'provider_id' => ProviderVerificationClient::PASSWORD,
        'identifier' => test()->email,
    ])->assertCreated()->assertJsonPath('step.id', 'password');
}

/** @param array<string, mixed> $challenge @param array<string, string> $fields */
function profileSelectionSubmit(array $challenge, string $step, array $fields, ?string $clientId = null): TestResponse
{
    return test()->postJson('/api/v1/authentication/challenges/'.$challenge['challenge_id'].'/steps/'.$step, [
        'client_id' => $clientId ?? test()->client->getKey(),
        'submission_nonce' => $challenge['submission_nonce'],
        'fields' => $fields,
    ]);
}

function profileSelectionExchange(string $code, bool $includePortalAccess = false, bool $includeNativeApproval = false): TestResponse
{
    return test()->postJson('/api/v1/authentication/exchange', [
        'client_id' => test()->client->getKey(),
        'client_secret' => test()->clientSecret,
        'grant_type' => 'authorization_code',
        'response_mode' => 'identity_only',
        'code' => $code,
        'include_portal_access' => $includePortalAccess,
        'include_native_device_approval' => $includeNativeApproval,
    ]);
}

function profileSelectionMigratePrivileges(): void
{
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach ([
            '2026_05_18_230642_create_roles_table.php',
            '2026_05_18_230645_create_permissions_table.php',
            '2026_05_18_230653_create_authenticatable_role_references_table.php',
            '2026_05_18_230654_create_authenticatable_permission_references_table.php',
        ] as $migration) {
            (require database_path('migrations/RestrictionsConnection/'.$migration))->up();
        }
    });
}

test('renews settings only on request for the live, allowlisted portal session', function (): void {
    profileSelectionMigratePrivileges();
    (require database_path('migrations/AuthConnection/2026_11_29_050000_add_account_settings_temporary_attachments.php'))->up();
    $this->travelTo(now()->startOfSecond());
    config([
        'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'settings-refresh'])->all(),
        'authentication-providers.account_settings.client_ids' => [],
    ]);
    $this->client->update(['AllowedAudiences' => [PortalAccountAccess::AUDIENCE], 'AllowedScopes' => ['portal.network.read']]);
    $pin = tempnam(sys_get_temp_dir(), 'nova-settings-portal');
    file_put_contents($pin, $this->client->getKey());
    $setting = 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE';
    $previous = getenv($setting);
    putenv($setting.'='.$pin);
    try {
        $exchange = '/api/v1/authentication/exchange';
        $profiles = '/api/v1/account/settings/profiles';
        $client = $this->client->getKey();
        $code = profileSelectionSubmit(profileSelectionStart()->json(), 'password', ['password' => $this->password])
            ->assertOk()->json('authorization_code');
        $token = $this->withBasicAuth($client, $this->clientSecret)->postJson($exchange, [
            'grant_type' => 'authorization_code', 'code' => $code, 'include_portal_access' => true, 'include_account_access' => true,
        ])->assertOk()->assertJsonMissingPath('account_access')->json('portal_refresh.refresh_token');
        $refresh = ['grant_type' => 'portal_refresh', 'refresh_token' => $token];
        $settings = $refresh + ['include_account_access' => true];
        $this->postJson($exchange, $settings)->assertOk()->assertJsonMissingPath('account_access');

        config(['authentication-providers.account_settings.client_ids' => [$client]]);
        $this->postJson($exchange, $refresh)->assertOk()->assertJsonMissingPath('account_access');
        $ticket = $this->postJson($exchange, $settings)->assertOk()->assertJsonPath('account_access.expires_in', 900)
            ->assertJsonMissingPath('native_device_session')->assertJsonMissingPath('portal_refresh')->json('account_access.access_token');
        $this->withToken($ticket)->getJson($profiles)->assertOk()->assertJsonCount(0, 'profiles');
        $this->travel(901)->seconds();
        $this->getJson($profiles)->assertUnauthorized();

        $replacement = $this->withBasicAuth($client, $this->clientSecret)->postJson($exchange, $settings)->assertOk()
            ->assertJsonPath('account_access.expires_in', 900)->json('account_access.access_token');
        expect($replacement)->not->toBe($ticket);
        $this->withToken($replacement)->getJson($profiles)->assertOk();
        $this->travel(28800 - 901 - 30)->seconds();
        $last = $this->withBasicAuth($client, $this->clientSecret)->postJson($exchange, $settings)
            ->assertOk()->assertJsonPath('account_access.expires_in', 30)->json('account_access.access_token');
        $this->travel(31)->seconds();
        $this->postJson($exchange, $settings)->assertUnauthorized()->assertJsonMissingPath('account_access');
        $this->withToken($last)->getJson($profiles)->assertUnauthorized();
    } finally {
        putenv($previous === false ? $setting : $setting.'='.$previous);
        unlink($pin);
    }
});

test('completes Nova ID sign in without a profile when the Account has no eligible profiles', function (bool $hasSuspendedProfile): void {
    if ($hasSuspendedProfile) {
        profileSelectionCreate($this->account, 'Suspended')->update(['ProfileStatus' => 'Suspended']);
    }
    $challenge = profileSelectionStart()->json();
    $complete = profileSelectionSubmit($challenge, 'password', ['password' => $this->password])
        ->assertOk()->assertJsonPath('status', 'complete')->json();

    profileSelectionExchange($complete['authorization_code'])->assertOk()
        ->assertJsonPath('identity.account_id', $this->account->getKey())
        ->assertJsonPath('identity.profile_id', null);
})->with(['no profiles' => false, 'only an inactive profile' => true]);

test('requires an explicit selection when only one active profile belongs to the Account', function (): void {
    $profile = profileSelectionCreate($this->account, 'PublicName', 'Display Name');
    $challenge = profileSelectionStart()->assertDontSee($profile->getKey())->assertDontSee('Display Name')->json();
    $wrongPassword = profileSelectionSubmit($challenge, 'password', ['password' => Str::random(24)])
        ->assertUnauthorized()->assertDontSee($profile->getKey())->assertDontSee('Display Name')
        ->assertJsonMissingPath('authorization_code')->json();

    $pending = profileSelectionSubmit($wrongPassword, 'password', ['password' => $this->password])
        ->assertOk()->assertJsonPath('status', 'pending')->assertJsonPath('step.id', 'profile-selection')
        ->assertJsonPath('step.type', 'selection')->assertJsonPath('step.fields.0.id', 'profile_id')
        ->assertJsonPath('step.fields.0.type', 'select')->assertJsonPath('step.fields.0.required', true)
        ->assertJsonPath('step.fields.0.options', [['value' => $profile->getKey(), 'label' => 'Display Name']])
        ->assertJsonMissingPath('authorization_code')->assertHeader('Cache-Control', 'no-store, private')->json();
    $complete = profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()])
        ->assertOk()->assertJsonPath('status', 'complete')->json();

    profileSelectionExchange($complete['authorization_code'])->assertOk()
        ->assertJsonPath('identity.account_id', $this->account->getKey())
        ->assertJsonPath('identity.profile_id', $profile->getKey())->assertJsonPath('identity.display_name', 'Display Name');
    Http::assertSentCount(2);
});

test('returns only active owned profiles after both MFA factors complete', function (): void {
    $first = profileSelectionCreate($this->account, 'First Handle', 'First Display');
    $second = profileSelectionCreate($this->account, 'Second Handle');
    $foreign = profileSelectionCreate(profileSelectionAccount(), 'Foreign Display');
    $inactive = profileSelectionCreate($this->account, 'Inactive Display');
    $inactive->update(['ProfileStatus' => 'Locked']);
    $deleted = profileSelectionCreate($this->account, 'Deleted Display');
    $deleted->delete();
    profileSelectionEnroll($this->account, ProviderVerificationClient::TOTP, [
        'secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
        'last_accepted_timestep' => null,
    ]);

    $challenge = profileSelectionStart()->json();
    $totp = profileSelectionSubmit($challenge, 'password', ['password' => $this->password])
        ->assertOk()->assertJsonPath('step.id', 'totp')->assertDontSee($first->getKey())
        ->assertDontSee('First Display')->assertJsonMissingPath('authorization_code')->json();
    profileSelectionSubmit($totp, 'profile-selection', ['profile_id' => $first->getKey()])
        ->assertConflict()->assertJsonPath('error.code', 'auth.step_not_available');
    $wrongCode = profileSelectionSubmit($totp, 'totp', ['code' => '000000'])
        ->assertUnauthorized()->assertDontSee($first->getKey())->assertDontSee('First Display')
        ->assertJsonMissingPath('authorization_code')->json();
    $pending = profileSelectionSubmit($wrongCode, 'totp', ['code' => '152743'])
        ->assertOk()->assertJsonPath('status', 'pending')->assertJsonPath('step.id', 'profile-selection')
        ->assertJsonMissingPath('authorization_code')->assertDontSee($foreign->getKey())
        ->assertDontSee($inactive->getKey())->assertDontSee($deleted->getKey())->json();

    expect($pending['step']['fields'][0]['options'])->toEqualCanonicalizing([
        ['value' => $first->getKey(), 'label' => 'First Display'],
        ['value' => $second->getKey(), 'label' => 'Second Handle'],
    ]);
    $complete = profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $second->getKey()])
        ->assertOk()->assertJsonPath('status', 'complete')->json();
    profileSelectionExchange($complete['authorization_code'])->assertOk()
        ->assertJsonPath('identity.profile_id', $second->getKey())
        ->assertJsonPath('identity.display_name', 'Second Handle');
    Http::assertSentCount(3);
});

test('issues a profile-bound native approval grant only for the pinned Novaverse client in development', function (): void {
    profileSelectionMigratePrivileges();
    (require database_path('migrations/AuthConnection/2026_11_29_110000_create_native_device_grants_table.php'))->up();
    (require database_path('migrations/AuthConnection/2026_11_29_110001_add_native_device_wait_support.php'))->up();
    $profile = profileSelectionCreate($this->account, 'Native Approval');
    $pin = tempnam(sys_get_temp_dir(), 'native-novaverse-client');
    config([
        'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'native-device-test'])->all(),
        'native-login.novaverse_client_id_file' => $pin,
        'native-login.verification_uri' => 'http://127.0.0.1:4331/network/device/',
    ]);
    $signIn = function () use ($profile): string {
        $pending = profileSelectionSubmit(profileSelectionStart()->json(), 'password', ['password' => $this->password])
            ->assertOk()->assertJsonPath('step.id', 'profile-selection')->json();

        return profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()])
            ->assertOk()->assertJsonPath('status', 'complete')->json('authorization_code');
    };

    try {
        file_put_contents($pin, $this->client->getKey());
        config(['infrastructure.dev_sandbox' => 'production']);
        profileSelectionExchange($signIn(), includeNativeApproval: true)->assertOk()->assertJsonMissingPath('native_device_approval');
        config(['infrastructure.dev_sandbox' => 'development']);
        file_put_contents($pin, Str::uuid()->toString());
        profileSelectionExchange($signIn(), includeNativeApproval: true)->assertOk()->assertJsonMissingPath('native_device_approval');
        file_put_contents($pin, $this->client->getKey());
        $approval = profileSelectionExchange($signIn(), includeNativeApproval: true)->assertOk()
            ->assertJsonPath('identity.profile_id', $profile->getKey())
            ->assertJsonPath('native_device_approval.expires_in', 300)
            ->assertJsonMissingPath('native_device_approval.refresh_token')->json('native_device_approval.access_token');

        $prefix = '/api/v1/native-login/';
        $verifier = Str::random(64);
        $start = [
            'client_id' => 'celestia-native',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
        ];
        $device = $this->postJson($prefix.'device-authorization', $start)->assertOk()->json();
        $choice = ['user_code' => $device['user_code'], 'decision' => 'approve'];
        $this->postJson($prefix.'decision', $choice)->assertUnauthorized();
        $this->withToken($approval)->getJson('/api/v1/discovery/endpoints')->assertUnauthorized();
        $this->postJson($prefix.'decision', $choice)->assertOk()->assertExactJson(['status' => 'approved']);
        $poll = [
            'client_id' => 'celestia-native', 'device_code' => $device['device_code'],
            'code_verifier' => $verifier, 'wait_seconds' => 1,
        ];
        $this->withoutToken()->postJson($prefix.'device-token', $poll)->assertOk()->assertJsonPath('token_type', 'Bearer');
        $this->postJson($prefix.'device-token', $poll)->assertStatus(400)->assertExactJson(['error' => 'expired_token']);

        $other = $this->postJson($prefix.'device-authorization', $start)->assertOk()->json();
        $profile->update(['ProfileStatus' => 'Suspended']);
        $this->withToken($approval)->postJson($prefix.'decision', ['user_code' => $other['user_code'], 'decision' => 'approve'])
            ->assertUnauthorized();
    } finally {
        unlink($pin);
    }
});

test('keeps the Novaverse device browser proof separate from account settings access', function (): void {
    profileSelectionMigratePrivileges();
    (require database_path('migrations/AuthConnection/2026_11_29_050000_add_account_settings_temporary_attachments.php'))->up();
    (require database_path('migrations/AuthConnection/2026_11_29_121200_register_native_device_browser_proof.php'))->up();
    $pin = tempnam(sys_get_temp_dir(), 'native-novaverse-client');
    try {
        file_put_contents($pin, $this->client->getKey());
        config([
            'auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'native-device-proof'])->all(),
            'authentication-providers.account_settings.client_ids' => [$this->client->getKey()],
            'infrastructure.dev_sandbox' => 'development',
            'native-login.novaverse_client_id_file' => $pin,
        ]);
        $code = profileSelectionSubmit(profileSelectionStart()->json(), 'password', ['password' => $this->password])
            ->assertOk()->assertJsonPath('status', 'complete')->json('authorization_code');
        $reply = $this->postJson('/api/v1/authentication/exchange', [
            'grant_type' => 'authorization_code', 'code' => $code, 'response_mode' => 'identity_only',
            'client_id' => $this->client->getKey(), 'client_secret' => $this->clientSecret, 'include_account_access' => true,
        ])->assertOk()->assertJsonPath('account_access.expires_in', 900)->assertJsonPath('native_device_session.expires_in', 7200);
        $proof = $reply->json('native_device_session.access_token');
        $approval = '/api/v1/native-login/session-approval';
        $this->withToken($proof)->getJson('/api/v1/account/settings')->assertUnauthorized();
        $this->flushHeaders()->postJson($approval, ['account_session' => $proof])->assertUnauthorized();
        $this->travel(16)->minutes();
        $this->withBasicAuth($this->client->getKey(), $this->clientSecret)
            ->postJson($approval, ['account_session' => $proof])->assertOk()->assertJsonPath('native_device_approval.expires_in', 300);
        $this->travel(105)->minutes();
        $this->postJson($approval, ['account_session' => $proof])->assertUnauthorized();
    } finally {
        unlink($pin);
    }
});

test('refreshes the choices and rotates the nonce after a stale or foreign selection', function (): void {
    $eligible = profileSelectionCreate($this->account, 'Remaining');
    $stale = profileSelectionCreate($this->account, 'Removed');
    $foreign = profileSelectionCreate(profileSelectionAccount(), 'Foreign');
    $pending = profileSelectionSubmit(profileSelectionStart()->json(), 'password', ['password' => $this->password])
        ->assertOk()->assertJsonPath('step.id', 'profile-selection')->json();
    $stale->delete();

    $retry = profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $stale->getKey()])
        ->assertUnauthorized()->assertJsonPath('error.code', 'auth.invalid_profile')
        ->assertJsonPath('step.fields.0.options', [['value' => $eligible->getKey(), 'label' => 'Remaining']])
        ->assertJsonMissingPath('authorization_code')->json();
    expect($retry['submission_nonce'])->not->toBe($pending['submission_nonce']);
    profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $eligible->getKey()])
        ->assertConflict()->assertJsonPath('error.code', 'auth.challenge_mismatch');
    $retry = profileSelectionSubmit($retry, 'profile-selection', ['profile_id' => $foreign->getKey()])
        ->assertUnauthorized()->assertJsonPath('error.code', 'auth.invalid_profile')
        ->assertJsonMissingPath('authorization_code')->assertDontSee($foreign->getKey())->json();
    profileSelectionSubmit($retry, 'profile-selection', ['profile_id' => $eligible->getKey()])
        ->assertOk()->assertJsonPath('status', 'complete');
});

test('ends the authenticated challenge when the final eligible profile becomes inactive', function (): void {
    $profile = profileSelectionCreate($this->account, 'Only Choice');
    $pending = profileSelectionSubmit(profileSelectionStart()->json(), 'password', ['password' => $this->password])
        ->assertOk()->assertJsonPath('step.id', 'profile-selection')->json();
    $profile->update(['ProfileStatus' => 'Suspended']);
    profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()])
        ->assertUnauthorized()->assertJsonPath('error.code', 'auth.no_eligible_profiles')
        ->assertJsonMissingPath('authorization_code');
    profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()])
        ->assertConflict()->assertJsonPath('error.code', 'auth.challenge_consumed');
});

test('keeps the profile step bound to the original client and 15 minute expiry', function (): void {
    $profile = profileSelectionCreate($this->account, 'Time Bound');
    $challenge = profileSelectionStart()->json();
    $pending = profileSelectionSubmit($challenge, 'password', ['password' => $this->password])->assertOk()->json();
    profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()], (string) Str::uuid())
        ->assertBadRequest()->assertJsonPath('error.code', 'auth.challenge_mismatch')->assertJsonMissingPath('authorization_code');

    $challenge = profileSelectionStart()->json();
    $this->travel(14)->minutes();
    $pending = profileSelectionSubmit($challenge, 'password', ['password' => $this->password])
        ->assertOk()->assertJsonPath('expires_in', fn (int $seconds): bool => $seconds > 0 && $seconds <= 60)->json();
    $this->travel(61)->seconds();
    profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()])
        ->assertGone()->assertJsonPath('error.code', 'auth.challenge_expired')->assertJsonMissingPath('authorization_code');
});

test('the authorization code cannot outlive the original profile challenge', function (): void {
    $start = now()->startOfSecond();
    $this->travelTo($start);
    $profile = profileSelectionCreate($this->account, 'Last Seconds');
    $challenge = profileSelectionStart()->json();
    $this->travelTo($start->copy()->addSeconds(895));
    $pending = profileSelectionSubmit($challenge, 'password', ['password' => $this->password])
        ->assertOk()->assertJsonPath('expires_in', 5)->json();
    $this->travelTo($start->copy()->addSeconds(897));
    $complete = profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()])
        ->assertOk()->assertJsonPath('status', 'complete')->assertJsonPath('code_expires_in', 3)->json();
    $this->travelTo($start->copy()->addSeconds(900));
    profileSelectionExchange($complete['authorization_code'])->assertBadRequest()
        ->assertJsonPath('error.code', 'auth.invalid_authorization_code');
});

test('rechecks the selected profile and owning Account before a code can be exchanged', function (string $change): void {
    $profile = profileSelectionCreate($this->account, 'Selected');
    $pending = profileSelectionSubmit(profileSelectionStart()->json(), 'password', ['password' => $this->password])
        ->assertOk()->assertJsonPath('step.id', 'profile-selection')->json();
    $complete = profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()])
        ->assertOk()->assertJsonPath('status', 'complete')->json();

    match ($change) {
        'deletion' => $profile->delete(),
        'suspension' => $profile->update(['ProfileStatus' => 'Suspended']),
        'owner change' => $profile->update(['AccountIdentifier' => profileSelectionAccount()->getKey()]),
        'account closure' => $this->account->update(['ClosedAt' => now()]),
    };

    profileSelectionExchange($complete['authorization_code'])->assertBadRequest()
        ->assertJsonPath('error.code', 'auth.invalid_authorization_code')->assertJsonMissingPath('identity');
})->with(['deletion', 'suspension', 'owner change', 'account closure']);

test('operator approval survives short tokens only for the same live signed-in administrator', function (string $end): void {
    profileSelectionMigratePrivileges();
    DB::usingConnection('RestrictionsConnection', function (): void {
        (require database_path('migrations/RestrictionsConnection/2026_05_18_230649_create_role_permission_references_table.php'))->up();
    });
    (require database_path('migrations/AuthConnection/2026_11_29_110000_create_native_device_grants_table.php'))->up();
    (require database_path('migrations/AuthConnection/2026_11_29_110001_add_native_device_wait_support.php'))->up();
    $role = 'com.epicnova.roles.network-administrator';
    DB::connection('RestrictionsConnection')->table('Roles')->insert(['RoleIdentifier' => $role]);
    $references = DB::connection('RestrictionsConnection')->table('AuthenticatableRoleReferences');
    $references->insert(['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid(),
        'AuthenticatableIdentifier' => $this->account->getKey(), 'RoleIdentifier' => $role]);
    $this->travelTo(now()->startOfSecond());
    config(['auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'operator-test'])->all(),
        'native-login.verification_uri' => 'http://127.0.0.1:4331/network/device/']);
    $this->client->update(['AllowedAudiences' => [PortalAccountAccess::AUDIENCE], 'AllowedScopes' => ['portal.network.read']]);
    $pin = tempnam(sys_get_temp_dir(), 'operator-portal');
    file_put_contents($pin, $this->client->getKey());
    $setting = 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE';
    $previous = getenv($setting);
    putenv($setting.'='.$pin);
    try {
        $profile = profileSelectionCreate($this->account, 'Operations');
        profileSelectionEnroll($this->account, ProviderVerificationClient::TOTP, [
            'secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
            'last_accepted_timestep' => null,
        ]);
        $totp = profileSelectionSubmit(profileSelectionStart()->json(), 'password', ['password' => $this->password])
            ->assertOk()->assertJsonPath('step.id', 'totp')->json();
        $pending = profileSelectionSubmit($totp, 'totp', ['code' => '152743'])->assertOk()->json();
        $complete = profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()])->json();
        $login = profileSelectionExchange($complete['authorization_code'], includePortalAccess: true)->assertOk()->json();
        $exchange = '/api/v1/authentication/exchange';
        $base = ['client_id' => $this->client->getKey(), 'client_secret' => $this->clientSecret,
            'grant_type' => 'portal_refresh', 'refresh_token' => $login['portal_refresh']['refresh_token']];
        $verifier = Str::random(43);
        $device = $this->postJson('/api/v1/native-login/device-authorization', [
            'client_id' => 'celestia-native', 'code_challenge_method' => 'S256',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
        ])->assertOk()->json();
        $session = Str::random(43);
        $open = ['action' => 'open', 'handle' => $session, 'device_code' => $device['device_code'], 'code_verifier' => $verifier];
        $renew = ['action' => 'renew', 'handle' => $session];
        $send = fn ($op) => $this->withoutToken()->postJson($exchange, $base + ['operator' => $op]);
        $send($renew)->assertForbidden();
        $send($open)->assertForbidden();
        $this->withToken($login['portal_access']['access_token'])->postJson('/api/v1/native-login/decision', [
            'user_code' => $device['user_code'], 'decision' => 'approve',
        ])->assertOk();
        $send(['code_verifier' => Str::random(43)] + $open)->assertForbidden();
        $first = $send($open)->assertOk()->assertJsonPath('operator_access.expires_in', 300)
            ->assertJsonPath('operator_access.approved_until', now()->timestamp + 3600)->json('operator_access');
        $send($open)->assertForbidden();
        $send(['handle' => Str::random(43)] + $renew)->assertForbidden();
        $this->postJson($exchange, $base)->assertOk()->assertJsonMissingPath('operator_access');
        if ($end === 'overlap') {
            $original = IssuedToken::where('TokenState', 'Active')->get()->sole(fn ($t) => str_contains($t->TokenPayload, 'operator_account'));
            $expires = $original->TokenExpiry->timestamp;
            $this->travel(250)->seconds();
            $next = $send($renew)->assertOk()->json('operator_access');
            expect($next['access_token'])->not->toBe($first['access_token']);
            $send($renew)->assertOk()->assertJsonPath('operator_access.access_token', $next['access_token']);
            expect($original->fresh()->TokenState)->toBe('Active')
                ->and($original->fresh()->TokenExpiry->timestamp)->toBe($expires);
            $send(['action' => 'close'] + $renew)->assertOk();
            expect(IssuedToken::where('TokenState', 'Active')->get()->filter(fn ($t) => str_contains($t->TokenPayload, 'operator_account')))->toBeEmpty();

            return;
        }
        if ($end === 'last minute') {
            $this->travel(3570)->seconds();
            $send($renew)->assertOk()->assertJsonPath('operator_access.expires_in', 30)
                ->assertJsonPath('operator_access.approved_until', $first['approved_until']);
            $this->travel(30)->seconds();
            $send($renew)->assertForbidden();

            return;
        }
        $this->travel(301)->seconds();
        $second = $send($renew)->assertOk()->assertJsonPath('operator_access.expires_in', 300)
            ->assertJsonPath('operator_access.approved_until', $first['approved_until'])->json('operator_access');
        expect($second['access_token'])->not->toBe($first['access_token']);
        $token = IssuedToken::where('TokenState', 'Active')->get()->sole(fn ($t) => str_contains($t->TokenPayload, 'operator_account'));
        $claims = json_decode($token->TokenPayload, true);
        expect($claims['CurrentProfile'])->toBe($profile->getKey())
            ->and($claims['Scopes'])->toBe(['operator.network.access']);
        match ($end) {
            'disconnect' => $send(['action' => 'close'] + $renew)->assertOk(),
            'revocation' => $token->update(['TokenState' => 'Revoked']),
            'role' => $references->delete(),
            'expiry' => $this->travel(3300)->seconds(),
            'logout' => $this->postJson($exchange, ['grant_type' => 'portal_revoke'] + $base)->assertOk(),
        };
        $send($renew)->assertStatus($end === 'logout' ? 401 : 403)->assertJsonMissingPath('operator_access');
        if (in_array($end, ['disconnect', 'logout'])) {
            expect($token->fresh()->TokenState)->toBe('Revoked');
        }
    } finally {
        putenv($previous === false ? $setting : $setting.'='.$previous);
        unlink($pin);
    }
})->with(['disconnect', 'revocation', 'role', 'expiry', 'logout', 'overlap', 'last minute']);

test('binds the validated profile to the issued Portal token without adding Account privileges', function (): void {
    profileSelectionMigratePrivileges();
    config(['auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'profile-selection-test'])->all()]);
    $this->client->update(['AllowedAudiences' => [PortalAccountAccess::AUDIENCE], 'AllowedScopes' => ['portal.network.read']]);
    $path = tempnam(sys_get_temp_dir(), 'nova-profile-portal');
    file_put_contents($path, $this->client->getKey());
    $setting = 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE';
    $previous = getenv($setting);
    putenv($setting.'='.$path);

    try {
        $profile = profileSelectionCreate($this->account, 'Portal Profile');
        $pending = profileSelectionSubmit(profileSelectionStart()->json(), 'password', ['password' => $this->password])
            ->assertOk()->assertJsonPath('step.id', 'profile-selection')->json();
        expect(IssuedToken::query()->count())->toBe(0);
        $complete = profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()])
            ->assertOk()->assertJsonPath('status', 'complete')->json();
        $result = profileSelectionExchange($complete['authorization_code'], includePortalAccess: true)
            ->assertOk()->assertJsonPath('identity.profile_id', $profile->getKey())
            ->assertJsonStructure(['portal_access' => ['access_token']])->json();

        $token = $result['portal_access']['access_token'];
        $bearer = app(BearerTokenService::class);
        $claims = $bearer->resolvePayloadFromBearer($token);
        expect($claims['CurrentProfile'])->toBe($profile->getKey())
            ->and($claims['sub'])->toBe([
                'authenticatable_id:'.$this->account->getKey(),
                'account_id:'.$this->account->getKey(),
            ])
            ->and($claims['Permissions'])->toBe([])
            ->and($claims['Scopes'])->toBe(['portal.network.read']);
        $this->travel(301)->seconds();
        expect(fn () => $bearer->resolvePayloadFromBearer($token))->toThrow(RuntimeException::class);
        $refresh = [
            'client_id' => $this->client->getKey(),
            'client_secret' => $this->clientSecret,
            'grant_type' => 'portal_refresh',
            'refresh_token' => $result['portal_refresh']['refresh_token'],
        ];
        $this->postJson('/api/v1/authentication/exchange', array_replace($refresh, ['client_secret' => 'incorrect']))
            ->assertUnauthorized();
        $renewed = $this->postJson('/api/v1/authentication/exchange', $refresh)->assertOk()
            ->json('portal_access.access_token');
        expect($renewed)->not->toBe($token)
            ->and($bearer->resolvePayloadFromBearer($renewed)['CurrentProfile'])->toBe($profile->getKey());
        config(['authentication-providers.account_settings.client_ids' => [$this->client->getKey()]]);
        $refresh['include_account_access'] = true;
        $this->postJson('/api/v1/authentication/exchange', $refresh)->assertOk()->assertJsonMissingPath('account_access');
        $profile->delete();
        $this->postJson('/api/v1/authentication/exchange', $refresh)->assertUnauthorized()->assertJsonMissingPath('account_access');
        expect(fn () => $bearer->resolvePayloadFromBearer($renewed))->toThrow(RuntimeException::class);
    } finally {
        putenv($previous === false ? $setting : $setting.'='.$previous);
        unlink($path);
    }
});

test('fresh consent authentication requires the enrolled factors and cannot be exchanged for a normal session', function (): void {
    profileSelectionMigratePrivileges();
    config(['auth.jwk' => JWKFactory::createRSAKey(2048, ['alg' => 'PS512', 'use' => 'sig', 'kid' => 'consent-selection-test'])->all()]);
    $this->client->update(['AllowedAudiences' => [PortalAccountAccess::AUDIENCE], 'AllowedScopes' => ['portal.network.read']]);
    $path = tempnam(sys_get_temp_dir(), 'nova-profile-consent');
    file_put_contents($path, $this->client->getKey());
    $setting = 'INFRA_PORTAL_NOVA_ID_CLIENT_ID_FILE';
    $previous = getenv($setting);
    putenv($setting.'='.$path);

    try {
        $profile = profileSelectionCreate($this->account, 'Consent Profile');
        profileSelectionEnroll($this->account, ProviderVerificationClient::TOTP, [
            'secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
            'last_accepted_timestep' => null,
        ]);
        $request = (string) Str::uuid();
        $challenge = $this->postJson('/api/v1/authentication/challenges', [
            'client_id' => $this->client->getKey(), 'provider_id' => ProviderVerificationClient::PASSWORD,
            'identifier' => $this->email, 'oauth_grant_request_id' => $request,
        ])->assertCreated()->json();
        $totp = profileSelectionSubmit($challenge, 'password', ['password' => $this->password])
            ->assertOk()->assertJsonPath('step.id', 'totp')->assertJsonMissingPath('authorization_code')->json();
        $pending = profileSelectionSubmit($totp, 'totp', ['code' => '152743'])
            ->assertOk()->assertJsonPath('step.id', 'profile-selection')->assertJsonMissingPath('authorization_code')->json();
        $code = profileSelectionSubmit($pending, 'profile-selection', ['profile_id' => $profile->getKey()])
            ->assertOk()->json('authorization_code');
        profileSelectionExchange($code, includePortalAccess: true)->assertBadRequest();
        $exchange = [
            'client_id' => $this->client->getKey(), 'client_secret' => $this->clientSecret, 'code' => $code,
            'grant_type' => 'authorization_code', 'include_portal_access' => true, 'response_mode' => 'identity_only',
            'oauth_grant_request_id' => $request,
        ];
        $this->postJson('/api/v1/authentication/exchange', ['oauth_grant_request_id' => (string) Str::uuid()] + $exchange)->assertBadRequest();
        $proof = $this->postJson('/api/v1/authentication/exchange', $exchange)->assertOk()
            ->assertJsonPath('identity.profile_id', $profile->getKey())
            ->assertJsonMissingPath('portal_refresh')->assertJsonMissingPath('account_access')
            ->assertJsonPath('portal_access.expires_in', 120)->json('portal_access.access_token');
        $this->postJson('/api/v1/authentication/exchange', $exchange)->assertBadRequest();
        $this->withToken($proof)->getJson('/api/v1/oauth/grants/list')->assertUnauthorized();
        $this->postJson('/api/v1/oauth/grants/decision', ['request_id' => (string) Str::uuid(), 'decision' => 'approve'])->assertUnauthorized();
    } finally {
        putenv($previous === false ? $setting : $setting.'='.$previous);
        unlink($path);
    }
});
