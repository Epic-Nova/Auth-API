<?php

namespace App\Services;

final class DashboardSchemaPublication
{
    public const array CDN_OPERATIONS = ['cdn.assets.browse', 'cdn.assets.list', 'cdn.resolve', 'cdn.policies.show', 'cdn.policies.update', 'cdn.policies.revoke'];

    public const array STORAGE_OPERATIONS = ['storage.status.read', 'storage.definitions.lookup'];

    private const array CDN_ROUTES = [
        'cdn.assets.browse' => ['GET', '/api/cdn/v1/browse'],
        'cdn.assets.list' => ['GET', '/api/cdn/v1/assets'],
        'cdn.resolve' => ['POST', '/api/cdn/v1/resolve'],
        'cdn.policies.show' => ['GET', '/api/auth/v1/cdn/read-policies'],
        'cdn.policies.update' => ['PUT', '/api/auth/v1/cdn/read-policies'],
        'cdn.policies.revoke' => ['DELETE', '/api/auth/v1/cdn/read-policies'],
    ];

    public static function cdnContracts(mixed $candidates): array
    {
        if (! is_array($candidates) || count($candidates) > count(self::CDN_ROUTES)) {
            return [];
        }

        $contracts = [];
        foreach ($candidates as $candidate) {
            $operation = is_array($candidate) ? ($candidate['operation'] ?? null) : null;
            if (! is_string($operation) || ! isset(self::CDN_ROUTES[$operation]) || isset($contracts[$operation])) {
                return [];
            }

            if ([$candidate['method'] ?? null, $candidate['path'] ?? null] !== self::CDN_ROUTES[$operation]
                || ($candidate['returns']['content_type'] ?? null) !== 'application/json'
                || ! in_array($candidate['authentication'] ?? null, ['none', 'required'], true)
                || ! self::label($candidate['description'] ?? null, 1024)
                || ! is_array($candidate['required'] ?? null) || ! is_array($candidate['optional'] ?? null)) {
                return [];
            }
            $contracts[$operation] = array_intersect_key($candidate, array_flip([
                'operation', 'method', 'path', 'description', 'authentication', 'required', 'optional', 'returns',
            ]));
        }

        return $contracts;
    }

    public static function storageContracts(mixed $candidates): array
    {
        if (! is_array($candidates) || count($candidates) !== count(self::STORAGE_OPERATIONS)) {
            return [];
        }

        $contracts = [];
        $allowed = EndpointSchemaManifest::storageCatalogContracts();
        foreach ($candidates as $candidate) {
            $operation = is_array($candidate) ? ($candidate['operation'] ?? null) : null;
            if (! is_string($operation) || ! isset($allowed[$operation]) || isset($contracts[$operation])) {
                return [];
            }
            $expected = $allowed[$operation];
            $required = $candidate['required'] ?? null;
            $returns = $candidate['returns'] ?? null;
            if (($candidate['method'] ?? null) !== 'GET' || ($candidate['path'] ?? null) !== '/api/auth'.substr($expected['path'], 4)
                || ($candidate['authentication'] ?? null) !== 'required' || ($candidate['optional'] ?? null) !== []
                || ! self::label($candidate['description'] ?? null, 1024) || ! is_array($required) || ! array_is_list($required)
                || count($required) !== count($expected['required']) || ($returns['type'] ?? null) !== 'object'
                || ($returns['content_type'] ?? null) !== 'application/json') {
                return [];
            }
            foreach ($expected['required'] as $index => $field) {
                $actual = $required[$index];
                if (! is_array($actual) || ($actual['name'] ?? null) !== $field['name'] || ($actual['type'] ?? null) !== $field['type']
                    || ($actual['location'] ?? null) !== 'query' || ! self::label($actual['description'] ?? null, 160)) {
                    return [];
                }
            }
            $contracts[$operation] = [
                'operation' => $operation, 'method' => 'GET', 'path' => $candidate['path'], 'description' => $candidate['description'],
                'authentication' => 'required', 'required' => array_map(fn (array $field) => array_intersect_key($field,
                    array_flip(['name', 'type', 'location', 'description'])), $required), 'optional' => [], 'returns' => $expected['returns'],
            ];
        }

        return $contracts;
    }

    public static function auth(): array
    {
        return AuthDashboardSchema::document();
    }

    /** @param list<string> $operations */
    public static function project(mixed $document, array $operations): ?array
    {
        if (! is_array($document) || ($document['version'] ?? null) !== 1
            || ! is_array($document['sections'] ?? null) || ! array_is_list($document['sections'])
            || count($document['sections']) > 16) {
            return null;
        }

        $contracts = EndpointSchemaManifest::contracts();
        $sections = [];
        foreach ($document['sections'] as $section) {
            if (! is_array($section) || ! self::identifier($section['id'] ?? null, '/^[a-z][a-z0-9-]{0,39}$/D')
                || ! self::label($section['label'] ?? null) || ! is_array($section['operations'] ?? null)
                || ! array_is_list($section['operations']) || count($section['operations']) > 24) {
                continue;
            }
            $actions = [];
            foreach ($section['operations'] as $item) {
                if (! is_array($item) || ! in_array($item['operation'] ?? null, $operations, true) || ! self::label($item['label'] ?? null)) {
                    continue;
                }
                $action = ['operation' => $item['operation'], 'label' => $item['label']];
                if (self::identifier($item['resultPath'] ?? null, '/^[A-Za-z][A-Za-z0-9_]{0,63}$/D')) {
                    $action['resultPath'] = $item['resultPath'];
                }
                $panel = $item['accountPanel'] ?? null;
                if (($item['kind'] ?? null) === 'detail' && ($contracts[$action['operation']]['method'] ?? null) === 'GET'
                    && is_array($panel) && self::label($panel['description'] ?? null, 160)) {
                    $action['accountPanel'] = ['description' => $panel['description']];
                    if (($panel['selfService'] ?? null) === 'account-settings') {
                        $action['accountPanel']['selfService'] = 'account-settings';
                    }
                }
                if (is_array($item['columns'] ?? null) && array_is_list($item['columns']) && count($item['columns']) <= 12) {
                    foreach ($item['columns'] as $column) {
                        if (is_array($column) && self::identifier($column['key'] ?? null, '/\A[A-Za-z][A-Za-z0-9_]{0,63}(?:\.[A-Za-z][A-Za-z0-9_]{0,63}){0,2}\z/')
                            && self::label($column['label'] ?? null)) {
                            $action['columns'][] = ['key' => $column['key'], 'label' => $column['label']];
                        }
                    }
                }
                $action += self::projectInteraction($item, $contracts[$item['operation']] ?? null);
                if (($action['kind'] ?? null) === 'detail' && ($item['showInActions'] ?? null) === false) {
                    $action['showInActions'] = false;
                }
                $actions[$action['operation']] = $action;
            }
            if ($actions !== []) {
                $projected = ['id' => $section['id'], 'label' => $section['label'], 'operations' => array_values($actions)];
                if (self::identifier($section['parent'] ?? null, '/^[a-z][a-z0-9-]{0,39}$/D') && $section['parent'] !== $section['id']) {
                    $projected['parent'] = $section['parent'];
                }
                $help = $section['help'] ?? null;
                if (is_array($help) && self::label($help['title'] ?? null)
                    && is_array($help['paragraphs'] ?? null) && array_is_list($help['paragraphs'])
                    && count($help['paragraphs']) >= 1 && count($help['paragraphs']) <= 6
                    && array_all($help['paragraphs'], static fn (mixed $paragraph): bool => self::label($paragraph, 480))) {
                    $projected['help'] = ['title' => $help['title'], 'paragraphs' => $help['paragraphs']];
                }
                $sections[$section['id']] = $projected;
            }
        }

        return $sections === [] ? null : ['version' => 1, 'sections' => array_values($sections)];
    }

    private static function projectInteraction(array $item, ?array $contract): array
    {
        $projected = [];
        $kind = $item['kind'] ?? null;
        $method = $contract['method'] ?? null;
        $kindMatches = match ($kind) {
            'list', 'detail' => $method === null || $method === 'GET',
            'create' => $method === null || $method === 'POST',
            'update' => $method === null || in_array($method, ['PUT', 'PATCH'], true),
            'remove' => $method === null || $method === 'DELETE',
            'action' => true,
            default => false,
        };
        if ($kindMatches) {
            $projected['kind'] = $kind;
        }
        $declared = $contract === null ? null : array_column([...$contract['required'], ...$contract['optional']], 'name');
        $input = fn (mixed $name): bool => self::identifier($name, '/^[A-Za-z][A-Za-z0-9_]{0,63}$/D')
            && ($declared === null || in_array($name, $declared, true));
        if (is_array($item['bindings'] ?? null) && ! array_is_list($item['bindings']) && count($item['bindings']) <= 16) {
            foreach ($item['bindings'] as $name => $column) {
                if ($input($name) && self::identifier($column, '/^[A-Za-z][A-Za-z0-9_]{0,63}$/D')) {
                    $projected['bindings'][$name] = $column;
                }
            }
        }
        if (is_array($item['fields'] ?? null) && array_is_list($item['fields']) && count($item['fields']) <= 32) {
            $fields = [];
            foreach ($item['fields'] as $field) {
                if (! is_array($field) || ! $input($field['name'] ?? null) || ! self::label($field['label'] ?? null)) {
                    continue;
                }
                $key = $field['name'];
                $fields[$key] = ['name' => $key, 'label' => $field['label']];
                if (in_array($field['widget'] ?? null, ['textarea', 'datetime', 'select'], true)) {
                    $fields[$key]['widget'] = $field['widget'];
                }
                if (($fields[$key]['widget'] ?? null) === 'select' && is_array($field['options'] ?? null)
                    && array_is_list($field['options']) && count($field['options']) <= 24) {
                    foreach ($field['options'] as $option) {
                        if (! is_array($option) || ! self::label($option['label'] ?? null)) {
                            continue;
                        }
                        $value = $option['value'] ?? null;
                        if (is_bool($value) || is_int($value) || (is_float($value) && is_finite($value)) || self::label($value, 256)) {
                            $fields[$key]['options'][] = ['value' => $value, 'label' => $option['label']];
                        }
                    }
                }
            }
            if ($fields !== []) {
                $projected['fields'] = array_values($fields);
            }
        }

        return $projected;
    }

    private static function identifier(mixed $value, string $pattern): bool
    {
        return is_string($value) && preg_match($pattern, $value) === 1;
    }

    private static function label(mixed $value, int $limit = 80): bool
    {
        return is_string($value) && mb_strlen($value) >= 1 && mb_strlen($value) <= $limit
            && preg_match('/[\p{Cc}\p{Cf}]/u', $value) === 0;
    }
}
