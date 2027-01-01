<?php

namespace App\Services\Authentication;

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Connection;
use Illuminate\Encryption\Encrypter;
use Illuminate\Redis\Connections\PredisConnection;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Queue;
use RuntimeException;
use Throwable;

/**
 * Run with Auth writers and queue workers stopped. Also used by the standalone
 * upgrade adapter against older releases, so keep the inventory self-contained.
 */
final class ApplicationKeyRotation
{
    private const array FIELDS = [
        'AttachedData' => ['AttachedDataIdentifier', 'AttachedData', [
            'auth.credential.providers-v1' => 'Account',
            'auth.credential.vpn-profile-v1' => 'Account',
        ]],
        'TemporarilyAttachedData' => ['TemporarilyAttachedDataIdentifier', 'TemporarilyAttachedData', [
            'auth.credential.account-settings-access-v1' => 'Account',
            'auth.credential.device-approval-browser-v1' => 'Account',
            'auth.credential.account-settings-enrollment-v1' => 'Account',
            'Auth.LoginProgress' => 'Authenticatable',
        ]],
        'HostedProviderCredentialInvocations' => ['InvocationDigest', 'EncryptedReplacement', []],
    ];

    private string $blocker = 'unavailable';

    /** @return array{ok: bool, mode?: string, old?: int, new?: int, changed?: int, blockers: list<string>} */
    public function run(#[\SensitiveParameter] string $input): array
    {
        $this->blocker = 'input';
        try {
            $request = json_decode($input, true, 4, JSON_THROW_ON_ERROR);
            $mode = $request['mode'] ?? null;
            if (strlen($input) > 1024 || ! in_array($mode, ['inspect', 'rotate', 'verify'], true) || count($request) !== 3) {
                $this->refuse('input');
            }

            $old = $this->encrypter($request['old'] ?? null);
            $new = $this->encrypter($request['new'] ?? null);
            if (hash_equals($request['old'], $request['new'])) {
                $this->refuse('input');
            }

            $this->blocker = 'unavailable';
            if (! in_array(config('app.key'), [$request['old'], $request['new']], true)
                || config('app.cipher') !== 'AES-256-CBC' || config('app.previous_keys')
                || config('session.encrypt') || config('database.default') !== 'AuthConnection') {
                $this->refuse('configuration');
            }

            $db = DB::connection('AuthConnection');
            $this->checkSchema($db);
            $this->checkTransientData($db);

            return $db->transaction(function () use ($db, $mode, $old, $new): array {
                $counts = ['old' => 0, 'new' => 0, 'changed' => 0];
                foreach (self::FIELDS as $table => [$id, $column, $types]) {
                    $columns = [$id, $column];
                    if ($types !== []) {
                        array_push($columns, 'AttachedDataType', 'AttachedOn');
                    }
                    if ($table === 'AttachedData') {
                        $columns[] = 'UpdatedAt';
                    }
                    $rows = $db->table($table)->select($columns)->lockForUpdate()->lazyById(100, $id);
                    foreach ($rows as $row) {
                        $cipher = $row->$column;
                        if ($types === [] && $cipher === null) {
                            continue;
                        }
                        if ($types !== [] && ! $this->isEnvelope($row, $types, $cipher)) {
                            continue;
                        }
                        if (! is_string($cipher) || $cipher === '') {
                            $this->refuse('unreadable');
                        }
                        try {
                            $new->decryptString($cipher);
                            $counts['new']++;

                            continue;
                        } catch (DecryptException) {
                            // A mixed old/new inventory is expected when resuming.
                        }
                        try {
                            $bytes = $old->decryptString($cipher);
                        } catch (DecryptException) {
                            $this->refuse('unreadable');
                        }
                        if ($mode !== 'rotate') {
                            $counts['old']++;

                            continue;
                        }

                        // Never parse, unserialize or decrypt the inner credential.
                        $values = [$column => $new->encryptString($bytes)];
                        if ($table === 'AttachedData') {
                            $values['UpdatedAt'] = $row->UpdatedAt;
                        }
                        $record = $db->table($table)->where($id, $row->$id);
                        if ((clone $record)->where($column, $cipher)->update($values) !== 1) {
                            $this->refuse('verification');
                        }
                        $stored = $record->value($column);
                        if ($stored !== $values[$column] || ! hash_equals($bytes, $new->decryptString($stored))) {
                            $this->refuse('verification');
                        }
                        $counts['changed']++;
                        $counts['new']++;
                    }
                }
                if ($mode === 'verify' && $counts['old'] > 0) {
                    $this->refuse('verification');
                }

                return ['ok' => true, 'mode' => $mode, ...$counts, 'blockers' => []];
            });
        } catch (Throwable) {
            // Neither query exceptions nor row/key material belong in CLI output.
            return ['ok' => false, 'blockers' => [$this->blocker]];
        }
    }

    private function encrypter(#[\SensitiveParameter] mixed $key): Encrypter
    {
        if (! is_string($key) || ! str_starts_with($key, 'base64:')) {
            $this->refuse('input');
        }
        $bytes = base64_decode(substr($key, 7), true);
        if ($bytes === false || strlen($bytes) !== 32 || 'base64:'.base64_encode($bytes) !== $key) {
            $this->refuse('input');
        }

        return new Encrypter($bytes, 'AES-256-CBC');
    }

    /** @param array<string,string> $types */
    private function isEnvelope(object $row, array $types, mixed $cipher): bool
    {
        $type = (string) $row->AttachedDataType;
        if (isset($types[$type]) && $types[$type] === $row->AttachedOn) {
            return true;
        }

        if (preg_match('/^(auth\.credential\.|auth\.loginprogress)/i', $type)
            || str_contains((string) $cipher, 'eyJpdiI6I')) {
            $this->refuse('unsupported_data');
        }

        return false;
    }

    private function checkSchema(Connection $db): void
    {
        $schema = $db->getSchemaBuilder();
        $required = [
            'AttachedData' => ['AttachedDataType', 'AttachedOn', 'UpdatedAt'],
            'TemporarilyAttachedData' => ['AttachedDataType', 'AttachedOn', 'ExpiresAt'],
            'AttachedAuthenticationProviders' => ['ProviderData'],
            'OwnerReservations' => ['CodeMac', 'ExpiresAt', 'ClaimedAt'],
            'NativeDeviceGrants' => ['UserCodeHash', 'State', 'ExpiresAt'],
            'jobs' => ['queue'],
            'failed_jobs' => ['queue'],
        ];
        foreach (self::FIELDS as $table => [$id, $column]) {
            $required[$table] = [...($required[$table] ?? []), $id, $column];
        }
        foreach ($required as $table => $columns) {
            if (! $schema->hasColumns($table, $columns)) {
                $this->refuse('schema');
            }
        }
        if (in_array($db->getDriverName(), ['mysql', 'mariadb'], true)) {
            $tables = $db->table('information_schema.TABLES')->where('TABLE_SCHEMA', $db->getDatabaseName())
                ->whereIn('TABLE_NAME', array_keys(self::FIELDS))->where('ENGINE', 'InnoDB')->count();
            if ($tables !== count(self::FIELDS)) {
                $this->refuse('schema');
            }
        } elseif ($db->getDriverName() !== 'sqlite') {
            $this->refuse('configuration');
        }
    }

    private function checkTransientData(Connection $db): void
    {
        if ($db->table('AttachedAuthenticationProviders')->where('ProviderData', 'like', '%totp_secret_ciphertext%')
            ->orWhere('ProviderData', 'like', '%eyJpdiI6I%')->exists()) {
            $this->refuse('unsupported_data');
        }
        $now = now();
        if ($db->getSchemaBuilder()->hasTable('AccountInvitations') && $db->table('AccountInvitations')
            ->whereNotNull('Credential')->where('Remaining', '>', 0)->where('ExpiresAt', '>', $now->timestamp)->exists()) {
            $this->refuse('owner_activation');
        }
        if ($db->table('OwnerReservations')->whereNotNull('CodeMac')->whereNull('ClaimedAt')
            ->where('ExpiresAt', '>', $now->timestamp)->exists()) {
            $this->refuse('owner_activation');
        }
        if ($db->table('NativeDeviceGrants')->where('State', 'Pending')->where('ExpiresAt', '>', $now)->exists()) {
            $this->refuse('device_login');
        }
        if ($db->table('TemporarilyAttachedData')->where('AttachedDataType', 'Auth.LoginProgress')
            ->where(fn ($query) => $query->whereNull('ExpiresAt')->orWhere('ExpiresAt', '>', $now))->exists()
            || $this->hasCachedChallenge($db)) {
            $this->refuse('login_challenge');
        }
        $queue = config('queue.default');
        if (! in_array($queue, ['sync', 'database', 'redis'], true)
            || ! in_array(config('queue.failed.driver'), ['database', 'database-uuids', 'null'], true)
            || config('queue.failed.database') !== 'AuthConnection' || config('queue.failed.table') !== 'failed_jobs'
            || ($queue === 'database' && (! in_array(config('queue.connections.database.connection'), [null, 'AuthConnection'], true)
                || config('queue.connections.database.table') !== 'jobs'))) {
            $this->refuse('configuration');
        }
        if ($db->table('jobs')->where('queue', 'auth-mail')->exists()
            || $db->table('failed_jobs')->where('queue', 'auth-mail')->exists()
            || ($queue === 'redis' && Queue::connection()->size('auth-mail') > 0)) {
            $this->refuse('encrypted_jobs');
        }
    }

    private function hasCachedChallenge(Connection $db): bool
    {
        if (config('cache.default') === 'array') {
            return false;
        }
        $store = Cache::store()->getStore();
        $prefix = $store->getPrefix().'authentication-challenge:';
        if (config('cache.default') === 'database') {
            if (! in_array(config('cache.stores.database.connection'), [null, 'AuthConnection'], true)) {
                $this->refuse('configuration');
            }

            return $db->table(config('cache.stores.database.table'))->where('expiration', '>', time())
                ->where('key', 'like', $prefix.str_repeat('_', 64))->exists();
        }
        if (config('cache.default') !== 'redis' || ! $store->connection() instanceof PredisConnection) {
            $this->refuse('configuration');
        }
        $client = $store->connection()->client();
        $pattern = ($client->getOptions()->prefix ?: '').$prefix.str_repeat('?', 64);
        $cursor = '0';
        do {
            $result = $client->executeRaw(['SCAN', $cursor, 'MATCH', $pattern, 'COUNT', '500']);
            if (! is_array($result) || ! is_array($result[1] ?? null) || ! ctype_digit((string) $result[0])) {
                $this->refuse('unavailable');
            }
            [$cursor, $keys] = $result;
            if ($keys !== []) {
                return true;
            }
        } while ((string) $cursor !== '0');

        return false;
    }

    private function refuse(string $reason): never
    {
        $this->blocker = $reason;

        throw new RuntimeException;
    }
}
