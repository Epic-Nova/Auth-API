<?php

use App\Models\Authentication\AttachableData;
use App\Services\Authentication\AccountSettingsTickets;
use App\Services\Authentication\ApplicationKeyRotation;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Encryption\Encrypter;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Symfony\Component\Process\Process;

beforeEach(function (): void {
    $this->old = new Encrypter(random_bytes(32), 'AES-256-CBC');
    $this->new = new Encrypter(random_bytes(32), 'AES-256-CBC');
    $this->request = [
        'mode' => 'rotate',
        'old' => 'base64:'.base64_encode($this->old->getKey()),
        'new' => 'base64:'.base64_encode($this->new->getKey()),
    ];
    $this->rotation = new ApplicationKeyRotation;
    $this->database = tempnam(sys_get_temp_dir(), 'auth-rotation-');
    config([
        'app.key' => $this->request['old'],
        'app.previous_keys' => [],
        'database.default' => 'AuthConnection',
        'database.connections.AuthConnection' => [
            'driver' => 'sqlite',
            'database' => $this->database,
            'foreign_key_constraints' => false,
        ],
        'queue.failed.driver' => 'database-uuids',
        'queue.failed.database' => 'AuthConnection',
        'session.encrypt' => false,
    ]);
    DB::purge('AuthConnection');
    foreach ([
        '2026_05_18_230611_create_attached_authentication_providers_table.php',
        '2026_05_18_230616_create_attached_data_table.php',
        '2026_05_18_230617_create_temporarily_attached_data_table.php',
        '2026_11_29_040100_create_hosted_provider_credential_invocations.php',
        '2026_11_29_110000_create_native_device_grants_table.php',
        '2026_12_29_154024_create_auth_runtime_tables.php',
        '2026_12_31_120822_create_owner_reservations_table.php',
    ] as $migration) {
        (require database_path('migrations/AuthConnection/'.$migration))->up();
    }

    $this->inner = (new Encrypter(random_bytes(32), 'AES-256-CBC'))->encryptString(random_bytes(32));
    $this->bytes = "\x00\xff\n".$this->inner."\n ";
    $this->initial = $this->old->encryptString($this->bytes);
    $this->provider = [
        'AttachedDataIdentifier' => (string) Str::ulid(),
        'AttachedOnIdentifier' => (string) Str::uuid(),
        'AttachedOn' => 'Account',
        'AttachedDataType' => AttachableData::PROVIDER_CREDENTIALS,
        'AttachedData' => $this->initial,
        'UpdatedAt' => '2025-01-01 02:03:04',
    ];
    DB::table('AttachedData')->insert($this->provider);
});

afterEach(function (): void {
    DB::purge('AuthConnection');
    unlink($this->database);
});

test('dry run, mixed-key resume, retry and reversal preserve every inner byte and existing target ciphertext', function (): void {
    $alreadyRotated = $this->new->encryptString($this->bytes);
    DB::table('AttachedData')->insert([
        'AttachedDataIdentifier' => (string) Str::ulid(),
        'AttachedDataType' => AttachableData::VPN_PROFILE,
        'AttachedData' => $alreadyRotated,
    ] + $this->provider);
    DB::table('AttachedData')->insert([
        'AttachedDataIdentifier' => (string) Str::ulid(),
        'AttachedDataType' => 'example.setting',
        'AttachedData' => 'unrelated',
    ] + $this->provider);
    foreach ([AccountSettingsTickets::ACCESS, AccountSettingsTickets::DEVICE_APPROVAL, AccountSettingsTickets::ENROLLMENT, AttachableData::LOGIN_PROGRESS] as $type) {
        DB::table('TemporarilyAttachedData')->insert([
            'TemporarilyAttachedDataIdentifier' => (string) Str::ulid(),
            'AttachedOnIdentifier' => $this->provider['AttachedOnIdentifier'],
            'AttachedOn' => $type === AttachableData::LOGIN_PROGRESS ? 'Authenticatable' : 'Account',
            'AttachedDataType' => $type,
            'TemporarilyAttachedData' => $this->initial,
            'ExpiresAt' => now()->subMinute(),
        ]);
    }
    foreach ([$this->initial, null] as $replacement) {
        DB::table('HostedProviderCredentialInvocations')->insert([
            'InvocationDigest' => hash('sha256', random_bytes(32)),
            'RegistrationIdentifier' => (string) Str::ulid(),
            'TokenIdentifier' => 'example',
            'ProviderIdentifier' => 'example',
            'Purpose' => 'replacement',
            'AccountIdentifier' => $this->provider['AttachedOnIdentifier'],
            'EnrollmentIdentifier' => (string) Str::ulid(),
            'EncryptedReplacement' => $replacement,
            'ExpiresAt' => now()->addMinute(),
        ]);
    }

    $run = fn (string $mode): array => $this->rotation->run(json_encode(['mode' => $mode] + $this->request));
    $provider = DB::table('AttachedData')->where('AttachedDataType', AttachableData::PROVIDER_CREDENTIALS);
    expect($run('inspect'))->toBe(['ok' => true, 'mode' => 'inspect', 'old' => 6, 'new' => 1, 'changed' => 0, 'blockers' => []])
        ->and($run('verify'))->toBe(['ok' => false, 'blockers' => ['verification']])
        ->and($provider->value('AttachedData'))->toBe($this->initial)
        ->and($run('rotate'))->toBe(['ok' => true, 'mode' => 'rotate', 'old' => 0, 'new' => 7, 'changed' => 6, 'blockers' => []]);

    $sealed = $provider->value('AttachedData');
    expect($this->new->decryptString($sealed))->toBe($this->bytes)
        ->and(fn () => $this->old->decryptString($sealed))->toThrow(DecryptException::class)
        ->and($provider->value('UpdatedAt'))->toBe($this->provider['UpdatedAt'])
        ->and(DB::table('AttachedData')->where('AttachedDataType', AttachableData::VPN_PROFILE)->value('AttachedData'))->toBe($alreadyRotated)
        ->and(DB::table('AttachedData')->where('AttachedDataType', 'example.setting')->value('AttachedData'))->toBe('unrelated')
        ->and(DB::table('HostedProviderCredentialInvocations')->whereNull('EncryptedReplacement')->count())->toBe(1);
    $invocation = DB::table('HostedProviderCredentialInvocations')->whereNotNull('EncryptedReplacement')->value('EncryptedReplacement');
    foreach (DB::table('TemporarilyAttachedData')->pluck('TemporarilyAttachedData')->push($invocation) as $cipher) {
        expect($this->new->decryptString($cipher))->toBe($this->bytes);
    }
    config(['app.key' => $this->request['new']]);
    expect($run('verify')['ok'])->toBeTrue()
        ->and($run('rotate')['changed'])->toBe(0)
        ->and($provider->value('AttachedData'))->toBe($sealed);
    [$this->request['old'], $this->request['new']] = [$this->request['new'], $this->request['old']];
    expect($run('rotate')['changed'])->toBe(7)
        ->and($this->old->decryptString($provider->value('AttachedData')))->toBe($this->bytes);
});

test('bad ciphertext in a later table rolls back earlier updates', function (): void {
    DB::table('TemporarilyAttachedData')->insert([
        'TemporarilyAttachedDataIdentifier' => (string) Str::ulid(),
        'AttachedOnIdentifier' => $this->provider['AttachedOnIdentifier'],
        'AttachedOn' => 'Account',
        'AttachedDataType' => AccountSettingsTickets::ACCESS,
        'TemporarilyAttachedData' => $this->inner,
    ]);
    expect($this->rotation->run(json_encode($this->request)))->toBe(['ok' => false, 'blockers' => ['unreadable']])
        ->and(DB::table('AttachedData')->value('AttachedData'))->toBe($this->initial);
});

test('a failed database readback aborts the transaction', function (): void {
    DB::unprepared("CREATE TRIGGER damage AFTER UPDATE ON AttachedData BEGIN UPDATE AttachedData SET AttachedData = 'truncated'; END");
    expect($this->rotation->run(json_encode($this->request)))->toBe(['ok' => false, 'blockers' => ['verification']])
        ->and(DB::table('AttachedData')->value('AttachedData'))->toBe($this->initial);
});

test('active key dependencies block writes without returning sensitive data', function (string $table, array $row, string $reason): void {
    DB::table($table)->insert($row);
    expect($this->rotation->run(json_encode($this->request)))->toBe(['ok' => false, 'blockers' => [$reason]])
        ->and(DB::table('AttachedData')->value('AttachedData'))->toBe($this->initial);
})->with([
    ['OwnerReservations', ['Singleton' => 1, 'CodeMac' => 'test', 'Network' => 'example', 'EmailKey' => 'user', 'AccountIdentifier' => 'id', 'Failures' => 0, 'ExpiresAt' => 2147483647], 'owner_activation'],
    ['NativeDeviceGrants', ['DeviceCodeHash' => 'device', 'UserCodeHash' => 'user', 'CodeChallenge' => 'challenge', 'PollInterval' => 5, 'NextPollAt' => '2037-01-01', 'ExpiresAt' => '2037-01-01'], 'device_login'],
    ['TemporarilyAttachedData', ['TemporarilyAttachedDataIdentifier' => 'id', 'AttachedOnIdentifier' => 'account', 'AttachedDataType' => 'Auth.LoginProgress', 'TemporarilyAttachedData' => 'opaque', 'ExpiresAt' => '2037-01-01'], 'login_challenge'],
    ['jobs', ['queue' => 'auth-mail', 'payload' => 'opaque', 'attempts' => 0, 'available_at' => 1, 'created_at' => 1], 'encrypted_jobs'],
    ['failed_jobs', ['queue' => 'auth-mail', 'connection' => 'redis', 'uuid' => 'uuid', 'payload' => 'opaque', 'exception' => 'failed'], 'encrypted_jobs'],
    ['AttachedAuthenticationProviders', ['AttachedAuthenticationProviderIdentifier' => 'id', 'AuthenticationProviderIdentifier' => 'provider', 'AuthenticatableIdentifier' => 'account', 'ProviderData' => '{"totp_secret_ciphertext":"private"}'], 'unsupported_data'],
]);

test('database cache distinguishes active challenges from rate counters and expired challenges', function (): void {
    config(['cache.default' => 'database', 'cache.stores.database.connection' => 'AuthConnection']);
    Cache::put('authentication-challenge:attempt:'.str_repeat('a', 64), 1, 60);
    $key = 'authentication-challenge:'.str_repeat('b', 64);
    Cache::put($key, 'opaque', 60);
    expect($this->rotation->run(json_encode($this->request)))->toBe(['ok' => false, 'blockers' => ['login_challenge']]);
    DB::table('cache')->where('key', 'like', '%'.$key)->update(['expiration' => time() - 1]);
    expect($this->rotation->run(json_encode($this->request))['changed'])->toBe(1);
});

test('unrecognized attachments, schema drift and key mismatches fail closed', function (): void {
    $run = fn (): array => $this->rotation->run(json_encode($this->request));
    DB::table('AttachedData')->update(['AttachedDataType' => 'unexpected']);
    expect($run()['blockers'])->toBe(['unsupported_data']);
    DB::table('AttachedData')->update(['AttachedDataType' => 'auth.credential.unknown', 'AttachedData' => 'opaque']);
    expect($run()['blockers'])->toBe(['unsupported_data']);
    DB::getSchemaBuilder()->drop('HostedProviderCredentialInvocations');
    expect($run()['blockers'])->toBe(['schema']);
    config(['app.key' => 'base64:'.base64_encode(random_bytes(32))]);
    expect($run()['blockers'])->toBe(['configuration']);
    $this->request['new'] = $this->request['old'];
    expect($run()['blockers'])->toBe(['input']);
    $this->request['new'] = 'base64:invalid';
    expect($run()['blockers'])->toBe(['input']);
});

test('Artisan and portable adapters share a private stdin contract', function (): void {
    $source = substr(file_get_contents(app_path('Services/Authentication/ApplicationKeyRotation.php')), 5)
        .substr(file_get_contents(base_path('scripts/rotate-app-key.php')), 5);
    $env = [
        'APP_ENV' => 'testing', 'APP_KEY' => $this->request['old'], 'APP_PREVIOUS_KEYS' => '',
        'DB_CONNECTION' => 'AuthConnection', 'AUTH_DB_URL' => 'sqlite:///'.$this->database,
        'CACHE_STORE' => 'array', 'SESSION_DRIVER' => 'array', 'SESSION_ENCRYPT' => 'false',
        'QUEUE_CONNECTION' => 'sync', 'QUEUE_FAILED_DRIVER' => 'database-uuids',
    ];
    foreach ([['artisan', 'infra:rotate-app-key', '--no-ansi', '--no-interaction'], ['scripts/rotate-app-key.php'], ['-r', $source]] as $command) {
        $process = new Process([PHP_BINARY, ...$command], base_path(), $env);
        $process->setInput(json_encode(['mode' => 'inspect'] + $this->request));
        expect($process->run())->toBe(0)
            ->and($process->getErrorOutput())->toBe('')
            ->and($process->getOutput())->toBe('{"ok":true,"mode":"inspect","old":1,"new":0,"changed":0,"blockers":[]}'.PHP_EOL);
        $process->setInput(json_encode(['new' => 'malformed'] + $this->request));
        expect($process->run())->toBe(1)
            ->and($process->getErrorOutput())->toBe('')
            ->and($process->getOutput())->toBe('{"ok":false,"blockers":["input"]}'.PHP_EOL);
    }
});
