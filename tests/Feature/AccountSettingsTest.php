<?php

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedAuthenticationProvider;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\TemporarilyAttachedData;
use App\Services\Authentication\AccountSettingsTickets;
use App\Services\Authentication\ProviderContractRelease;
use App\Services\Authentication\ProviderCredentialAttachments;
use App\Services\Authentication\ProviderVerificationClient;
use App\Services\Identity\EmailAddressRegistry;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

const ACCOUNT_SETTINGS_PATH = '/api/v1/account/settings';

beforeEach(function (): void {
    $this->gatewayFile = tempnam(sys_get_temp_dir(), 'account-settings-gateway');
    file_put_contents($this->gatewayFile, Str::random(43));
    $this->oauthClient = (string) Str::uuid();
    $this->oauthSecret = Str::random(48);

    $contracts = ProviderContractRelease::read(base_path('tests/Fixtures/hosted-provider-contracts.json'));
    $memory = ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true];
    config([
        'app.key' => 'base64:'.base64_encode(random_bytes(32)),
        'database.connections.AuthConnection' => $memory,
        'database.connections.RestrictionsConnection' => $memory,
        'authentication-providers.providers' => array_map(fn ($package) => $package['contract'], $contracts),
        'authentication-providers.experience.sign_in.generic_provider_options' => [ProviderVerificationClient::PASSWORD],
        'authentication-providers.gateway.origin' => 'https://account-settings-gateway.test',
        'authentication-providers.gateway.token_file' => $this->gatewayFile,
        'authentication-providers.account_settings.client_ids' => [$this->oauthClient],
        'authentication-providers.account_settings.totp_enrollment_enabled' => true,
    ]);
    DB::purge('AuthConnection');
    DB::purge('RestrictionsConnection');
    DB::usingConnection('RestrictionsConnection', function (): void {
        foreach (glob(database_path('migrations/RestrictionsConnection/2026_05_18_23065[78]*_table.php')) as $migration) {
            (require $migration)->up();
        }
    });

    $schema = Schema::connection('AuthConnection');
    $schema->create('Authenticatable', function (Blueprint $table): void {
        $table->uuid('AuthenticatableIdentifier')->primary();
        $table->string('AuthenticatableType');
        $table->timestamp('DeletedAt')->nullable();
    });
    $schema->create('Accounts', function (Blueprint $table): void {
        $table->uuid('AccountIdentifier')->primary();
        $table->timestamp('ClosedAt')->nullable();
        $table->timestamp('DeletedAt')->nullable();
    });
    $schema->create('OAuthClients', function (Blueprint $table): void {
        $table->uuid('OAuthClientIdentifier')->primary();
        $table->string('ClientSecretHash');
        $table->boolean('IsActive');
    });
    $schema->create('Profiles', function (Blueprint $table): void {
        $table->ulid('ProfileIdentifier')->primary();
        $table->uuid('AccountIdentifier');
        $table->string('ProfileStatus')->default('Active');
        $table->timestamp('DeletedAt')->nullable();
    });
    $schema->create('AuthenticationProviders', function (Blueprint $table): void {
        $table->ulid('AuthenticationProviderIdentifier')->primary();
        $table->string('ProviderFriendlyIdentifier')->unique();
        $table->string('ProviderDescription')->default('A registered provider');
        $table->string('ProviderState')->default('PublicAvailable');
        $table->boolean('bCanUserLoginWithProvider')->default(true);
    });
    $schema->create('AttachableData', function (Blueprint $table): void {
        $table->string('AttachableDataName')->primary();
        $table->string('AttachableDataCategory')->nullable();
        $table->string('AttachableDataDescription')->nullable();
        $table->string('AttachableForType')->default('Account');
        $table->string('AccessType')->default('NeedsAuthentication');
        $table->string('AttachmentPossibility')->default('InSettings');
        $table->string('AuthenticationType')->default('NoAuthenticationNeeded');
        $table->string('MultiFactorAuthenticationType')->default('NoMultiFactorAuthenticationNeeded');
        $table->string('AuthenticationAndOrApprovalOn')->nullable();
        $table->boolean('bCanHaveMultiple')->default(true);
        $table->integer('MaxAllowedCharacters')->default(128);
        $table->string('ValueMatchType')->default('NoMatchType');
    });
    DB::usingConnection('AuthConnection', function (): void {
        foreach ([
            '2026_05_18_230611_create_attached_authentication_providers_table.php',
            '2026_05_18_230616_create_attached_data_table.php',
            '2026_05_18_230617_create_temporarily_attached_data_table.php',
            '2026_11_02_184811_create_email_identities_table.php',
            '2026_11_02_184813_add_account_email_attachment.php',
            '2026_11_29_000002_add_login_factor_policy_to_authentication_providers.php',
            '2026_11_29_020000_add_authentication_challenge_progress_to_temporarily_attached_data.php',
            '2026_11_29_030000_move_provider_credentials_to_attached_data.php',
            '2026_11_29_050000_add_account_settings_temporary_attachments.php',
        ] as $migration) {
            (require database_path('migrations/AuthConnection/'.$migration))->up();
        }
    });

    $database = DB::connection('AuthConnection');
    $database->table('OAuthClients')->insert([
        'OAuthClientIdentifier' => $this->oauthClient, 'ClientSecretHash' => Hash::make($this->oauthSecret), 'IsActive' => true,
    ]);
    $this->passwordProvider = (string) Str::ulid();
    $this->totpProvider = (string) Str::ulid();
    $database->table('AuthenticationProviders')->insert([
        ['AuthenticationProviderIdentifier' => $this->passwordProvider, 'ProviderFriendlyIdentifier' => ProviderVerificationClient::PASSWORD, 'ProviderDescription' => ' PASSWORD ', 'LoginFactorStage' => 'Primary', 'LoginFactorChannel' => 'Password'],
        ['AuthenticationProviderIdentifier' => $this->totpProvider, 'ProviderFriendlyIdentifier' => ProviderVerificationClient::TOTP, 'ProviderDescription' => 'Authenticator', 'LoginFactorStage' => 'Secondary', 'LoginFactorChannel' => 'Authenticator'],
    ]);
    $this->testPassword = ' test-fixture-only ';
    $this->account = createAccountSettingsOwner($this->passwordProvider, 'owner@example.test', $this->testPassword);
    $this->otherAccount = createAccountSettingsOwner($this->passwordProvider, 'different@example.test', $this->testPassword);

    $this->pending = '{"sealed":"fixture-only"}';
    $this->enrollmentBinding = null;
    $this->matrixSize = 69;
    $this->testCode = '012345';
    $this->secondCode = '543210';
    Http::preventStrayRequests();
    Http::fake([
        'https://account-settings-gateway.test/providers/v1/verify' => function (Request $request) {
            $fields = $request['fields'];
            $document = json_decode($fields['credential_document'], true);
            if ($request['provider_id'] === ProviderVerificationClient::PASSWORD) {
                return Http::response(['verified' => Hash::check($fields['password'], $document['password_hash']), 'replacement_document' => null]);
            }

            $verified = $fields['code'] === $this->secondCode && ($document['step'] ?? null) === 1;

            return Http::response(['verified' => $verified, 'replacement_document' => $verified ? '{"step":2}' : null]);
        },
        'https://account-settings-gateway.test/providers/v1/action' => function (Request $request) {
            expect($request['provider_id'])->toBe(ProviderVerificationClient::TOTP);
            $fields = (array) $request['fields'];
            if ($request['action'] === 'totp.enrollment.begin') {
                expect($fields['account_label'])->toStartWith('Nova ID ');
                $this->enrollmentBinding = $fields['enrollment_binding'];

                return Http::response(['pending_document' => $this->pending, 'expires_in' => 900,
                    'qr' => ['size' => $this->matrixSize, 'modules' => str_repeat('1', $this->matrixSize ** 2)]]);
            }

            expect($request['action'])->toBe('totp.enrollment.confirm')
                ->and($fields['enrollment_binding'])->toBe($this->enrollmentBinding)
                ->and($fields['pending_document'])->toBe($this->pending);
            $verified = $fields['code'] === $this->testCode;

            return Http::response(['verified' => $verified, 'replacement_document' => $verified ? '{"step":1}' : null]);
        },
    ]);
});

afterEach(function (): void {
    unlink($this->gatewayFile);
});

function createAccountSettingsOwner(string $provider, string $email, string $password): string
{
    $account = (string) Str::uuid();
    $database = DB::connection('AuthConnection');
    $database->table('Authenticatable')->insert(['AuthenticatableIdentifier' => $account, 'AuthenticatableType' => 'Account']);
    $database->table('Accounts')->insert(['AccountIdentifier' => $account]);
    app(EmailAddressRegistry::class)->addVerifiedEmail($account, $email, now());
    $attachment = AttachedAuthenticationProvider::query()->create([
        'AttachedAuthenticationProviderIdentifier' => (string) Str::ulid(), 'AuthenticatableIdentifier' => $account,
        'AuthenticationProviderIdentifier' => $provider, 'ProviderState' => 'Verified', 'bIsPrimary' => true,
    ]);
    app(ProviderCredentialAttachments::class)->replace($attachment, null, json_encode(['password_hash' => Hash::make($password)], JSON_THROW_ON_ERROR));

    return $account;
}

function fetchAccountSettingsGrant(object $test, string $account, bool $optIn = true): array
{
    $prefix = '/api/v1/authentication';
    $client = $test->oauthClient;
    $start = $test->postJson($prefix.'/challenges', ['provider_id' => ProviderVerificationClient::PASSWORD,
        'identifier' => $account, 'client_id' => $client, 'intent' => 'sign_in'])->assertCreated()->json();
    $step = $test->postJson($prefix.'/challenges/'.$start['challenge_id'].'/steps/password', [
        'client_id' => $client, 'submission_nonce' => $start['submission_nonce'], 'fields' => ['password' => $test->testPassword],
    ])->assertOk()->json();

    return $test->postJson($prefix.'/exchange', [
        'grant_type' => 'authorization_code', 'client_id' => $client, 'client_secret' => $test->oauthSecret,
        'code' => $step['authorization_code'], 'include_account_access' => $optIn,
    ])->assertOk()->json();
}

test('only an opted-in NovaVerse login receives a separate team ticket', function (): void {
    expect(fetchAccountSettingsGrant($this, $this->account))->not->toHaveKey('team_ticket');
    config(['services.novaverse_registration_client' => $this->oauthClient]);
    expect(fetchAccountSettingsGrant($this, $this->account, false))->not->toHaveKey('team_ticket');
    $login = fetchAccountSettingsGrant($this, $this->account);
    expect($login['team_ticket'])->toMatch('/^[a-zA-Z0-9]{64}$/')
        ->not->toBe($login['account_access']['access_token']);
    $this->withToken($login['team_ticket'])->getJson(ACCOUNT_SETTINGS_PATH)->assertUnauthorized();
});

test('issues a narrowly scoped account access grant only for an opted-in and allowlisted client', function (): void {
    expect(fetchAccountSettingsGrant($this, $this->account, false))->not->toHaveKey('account_access');
    config(['authentication-providers.account_settings.client_ids' => []]);
    expect(fetchAccountSettingsGrant($this, $this->account))->not->toHaveKey('account_access');
    config(['authentication-providers.account_settings.client_ids' => [$this->oauthClient]]);

    $grant = fetchAccountSettingsGrant($this, $this->account)['account_access'];
    expect($grant['expires_in'])->toBe(900);
    $this->getJson(ACCOUNT_SETTINGS_PATH)->assertUnauthorized();
    $this->withToken($grant['access_token'])->getJson(ACCOUNT_SETTINGS_PATH)->assertOk()->assertJsonPath('version', 1)
        ->assertJsonPath('providers.0.label', 'Password')->assertJsonPath('providers.0.description', '');
    $this->postJson('/api/v1/authentication/validate')->assertUnauthorized();
    $this->travel(901)->seconds();
    $this->getJson(ACCOUNT_SETTINGS_PATH)->assertUnauthorized();
});

test('rejects an existing settings session when the account loses its verified email', function (): void {
    $grant = fetchAccountSettingsGrant($this, $this->account)['account_access']['access_token'];
    $this->withToken($grant)->getJson(ACCOUNT_SETTINGS_PATH)->assertOk();

    DB::connection('AuthConnection')->table('EmailIdentities')->where('AuthenticatableIdentifier', $this->account)->delete();

    $this->getJson(ACCOUNT_SETTINGS_PATH)->assertUnauthorized();
});

test('exposes only accessible settings metadata and changes only values belonging to the current account', function (): void {
    $database = DB::connection('AuthConnection');
    foreach (['Display Name' => [], 'Locked' => ['AuthenticationType' => 'NeedsApproval', 'AuthenticationAndOrApprovalOn' => 'Update'],
        'Hidden' => ['AuthenticationType' => 'NeedsAuthentication', 'AuthenticationAndOrApprovalOn' => 'Execute'],
        'Sign-up Only' => ['AttachmentPossibility' => 'OnAccountCreation'], 'Profile setting' => ['AttachableForType' => 'Profile'],
        'Restricted' => ['AccessType' => 'TrustedApplicationsOnly']] as $name => $values) {
        $database->table('AttachableData')->insert($values + [
            'AttachableDataName' => $name, 'AttachableDataCategory' => 'Account preferences', 'MaxAllowedCharacters' => 24,
        ]);
    }
    $other = AttachedData::query()->create(['AttachedOn' => 'Account', 'AttachedOnIdentifier' => $this->otherAccount,
        'AttachedDataType' => 'Display Name', 'AttachedData' => 'Someone else']);
    $grant = fetchAccountSettingsGrant($this, $this->account)['account_access']['access_token'];
    $summary = $this->withToken($grant)->getJson(ACCOUNT_SETTINGS_PATH)->assertOk()->assertJsonCount(1, 'sections')
        ->assertJsonPath('sections.0.label', 'Account preferences')->assertJsonCount(2, 'sections.0.fields')
        ->assertDontSee('Someone else')->assertDontSee(AttachableData::PROVIDER_CREDENTIALS)->json();
    $id = $summary['sections'][0]['fields'][0]['id'];
    expect($id)->toMatch('/^\w[\w.-]{0,127}$/');
    $path = ACCOUNT_SETTINGS_PATH.'/fields/'.$id.'/values';
    $this->patchJson($path.'/'.$other->getKey(), ['value' => 'Unauthorized edit'])->assertNotFound();
    $valueId = $this->postJson($path, ['value' => 'First name'])->assertOk()->assertJsonPath('sections.0.fields.0.values.0.value', 'First name')
        ->json('sections.0.fields.0.values.0.id');
    $this->postJson($path, ['value' => 'Duplicate'])->assertUnprocessable();
    $this->patchJson($path.'/'.$valueId, ['value' => 'New name'])->assertOk()->assertJsonPath('sections.0.fields.0.values.0.value', 'New name');
    $this->deleteJson($path.'/'.$valueId)->assertOk()->assertJsonCount(0, 'sections.0.fields.0.values');
    expect($other->fresh()->AttachedData)->toBe('Someone else');
});

test('binds TOTP enrollment to the account access grant and persists only after valid consent and first code', function (): void {
    $first = fetchAccountSettingsGrant($this, $this->account)['account_access']['access_token'];
    $otherSession = fetchAccountSettingsGrant($this, $this->account)['account_access']['access_token'];
    $otherAccount = fetchAccountSettingsGrant($this, $this->otherAccount)['account_access']['access_token'];
    $path = ACCOUNT_SETTINGS_PATH.'/providers/'.ProviderVerificationClient::TOTP.'/enrollment';
    $this->withToken($first)->postJson($path, ['fields' => ['password' => 'wrong']])->assertJsonValidationErrors('fields.password');
    $setup = $this->postJson($path, ['fields' => ['password' => $this->testPassword]])->assertOk()
        ->assertJsonPath('qr.size', 69)->assertJsonMissingPath('pending_document')->assertJsonMissingPath('enrollment_binding')->json();
    $body = ['ticket' => $setup['ticket'], 'fields' => ['code' => $this->testCode, 'consent' => true]];
    $enrollments = AttachedAuthenticationProvider::query()->where('AuthenticationProviderIdentifier', $this->totpProvider);
    expect($enrollments->exists())->toBeFalse();
    $this->withToken($otherSession)->postJson($path.'/confirm', $body)->assertConflict()->assertJsonPath('error.code', 'account_settings.enrollment_expired');
    $this->withToken($otherAccount)->postJson($path.'/confirm', $body)->assertConflict();
    $this->withToken($first)->postJson($path.'/confirm', ['ticket' => $setup['ticket'], 'fields' => ['code' => $this->testCode, 'consent' => false]])
        ->assertJsonValidationErrors('fields.consent');
    $this->postJson($path.'/confirm', ['ticket' => $setup['ticket'], 'fields' => ['code' => '000000', 'consent' => true]])
        ->assertJsonValidationErrors('fields.code');
    expect($enrollments->exists())->toBeFalse();
    $this->postJson($path.'/confirm', $body)->assertOk()->assertJsonPath('providers.1.enrolled', true);
    $credential = $enrollments->sole();
    expect(app(ProviderCredentialAttachments::class)->read($credential)['document'])->toBe('{"step":1}');
    expect(TemporarilyAttachedData::query()->where('AttachedDataType', AccountSettingsTickets::ENROLLMENT)->exists())->toBeFalse();
    $this->travel(61)->seconds();
    $this->postJson($path.'/confirm', $body)->assertConflict();
    $this->deleteJson($path, ['fields' => ['code' => $this->testCode]])->assertJsonValidationErrors('fields.code');
    $this->deleteJson($path, ['fields' => ['code' => $this->secondCode]])->assertOk()->assertJsonPath('providers.1.enrolled', false);
    expect($enrollments->exists())->toBeFalse();
    expect(app(ProviderCredentialAttachments::class)->read($credential))->toBeNull();
});
