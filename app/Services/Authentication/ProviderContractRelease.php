<?php

namespace App\Services\Authentication;

use JsonException;

final class ProviderContractRelease
{
    private const array ACTION_PATHS = [
        'start' => '/api/v1/authentication/challenges',
        'submit' => '/api/v1/authentication/challenges/{challenge_id}/steps/{step_id}',
    ];

    /** @return array<string, array{version: string, sha256: string, contract: array}> */
    public static function read(mixed $path): array
    {
        if (! is_string($path) || $path === '' || ! is_file($path) || ! is_readable($path)) {
            return [];
        }
        $input = @file_get_contents($path, length: 65_537);
        if (! is_string($input) || strlen($input) > 65_536) {
            return [];
        }
        try {
            $release = json_decode($input, true, 24, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return [];
        }

        $packages = is_array($release) && ($release['schema_version'] ?? null) === 1 ? ($release['providers'] ?? null) : null;
        if (! is_array($packages) || ! array_is_list($packages) || count($packages) > 16) {
            return [];
        }
        $providers = [];
        foreach ($packages as $entry) {
            $id = $entry['provider_id'] ?? null;
            $version = $entry['version'] ?? null;
            $digest = $entry['sha256'] ?? null;
            $contract = $entry['contract'] ?? null;
            if (! is_string($id) || ! preg_match('/\Acom\.epicnova\.authentication_provider\.[a-z][a-z0-9-]{0,39}\z/', $id)
                || isset($providers[$id])
                || ! is_string($version) || ! preg_match('/\A[0-9]{1,8}(?:\.[0-9]{1,8}){2}\z/', $version)
                || ! is_string($digest) || ! preg_match('/\A[a-f0-9]{64}\z/', $digest)
                || ! is_array($contract) || ($contract['id'] ?? null) !== $id || ! self::validContract($contract)) {
                return [];
            }
            $providers[$id] = ['version' => $version, 'sha256' => $digest, 'contract' => $contract];
        }

        return $providers;
    }

    private static function validContract(array $contract): bool
    {
        if (($contract['status'] ?? null) !== 'available' || ! is_array($contract['actions'] ?? null)
            || ! isset($contract['actions']['submit']) || ! self::validSteps($contract['steps'] ?? null)) {
            return false;
        }
        foreach ($contract['actions'] as $name => $action) {
            if (! is_array($action) || ! isset(self::ACTION_PATHS[$name]) || ($action['method'] ?? null) !== 'POST'
                || ($action['path'] ?? null) !== self::ACTION_PATHS[$name]) {
                return false;
            }
        }

        if (! array_key_exists('recovery', $contract)) {
            return true;
        }
        $recovery = $contract['recovery'];
        if (! is_array($recovery) || ($recovery['link']['placement'] ?? null) !== 'password_step_footer') {
            return false;
        }
        foreach (['request', 'complete'] as $action) {
            if (($recovery[$action]['path'] ?? null) !== '/api/v1/authentication/password/reset/'.$action
                || ! self::validSteps([$recovery[$action]['step'] ?? null])) {
                return false;
            }
        }

        return true;
    }

    private static function validSteps(mixed $steps): bool
    {
        if (! is_array($steps) || ! array_is_list($steps) || count($steps) < 1 || count($steps) > 8) {
            return false;
        }
        $identifiers = [];
        foreach ($steps as $step) {
            $id = is_array($step) ? ($step['id'] ?? null) : null;
            $fields = is_array($step) ? ($step['fields'] ?? null) : null;
            if (! self::identifier($id) || isset($identifiers[$id]) || ! is_array($fields)
                || ! array_is_list($fields) || count($fields) < 1 || count($fields) > 12) {
                return false;
            }
            $identifiers[$id] = true;
            foreach ($fields as $field) {
                if (! is_array($field) || ! self::identifier($field['id'] ?? null)
                    || ! in_array($field['type'] ?? null, ['text', 'email', 'password', 'otp', 'checkbox'], true)) {
                    return false;
                }
            }
        }

        return true;
    }

    private static function identifier(mixed $value): bool
    {
        return is_string($value) && preg_match('/\A[a-z][a-z0-9_-]{0,63}\z/', $value) === 1;
    }
}
