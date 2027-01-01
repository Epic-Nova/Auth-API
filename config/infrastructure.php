<?php

// Each comma-separated list is an additional all-of requirement, evaluated at every check.
$gatewayAccess = [];
foreach (['environment' => ['production', 'staging', 'development'], 'deployment' => ['release', 'beta', 'alpha', 'testing']] as $kind => $labels) {
    foreach ($labels as $label) {
        foreach (['Roles', 'Permissions'] as $grant) {
            $list = env('INFRA_GATEWAY_'.strtoupper($kind.'_'.$label.'_'.$grant), '');
            $gatewayAccess[$kind][$label][$grant] = $list === '' ? []
                : (is_string($list) ? array_map('trim', explode(',', $list)) : null);
        }
    }
}

return [
    'registration_provider' => env('NOVA_REGISTRATION_PROVIDER', '/opt/celestia/registration-provider.php'),
    'gateway_access' => $gatewayAccess,
    'gateway_verifications_per_minute' => env('INFRA_GATEWAY_VERIFICATIONS_PER_MINUTE', 60000),
    'dev_sandbox' => env('INFRA_DEV_SANDBOX'),
    'readiness_enabled' => env('INFRA_AUTH_READINESS_ENABLED', false),
    'auth_shard_identifier' => env('INFRA_BOOT_AUTH_SHARD_ID'),
    'auth_identity_uuid' => env('INFRA_BOOT_AUTH_IDENTITY_UUID'),
    'auth_profile_key_file' => env('INFRA_BOOT_AUTH_PROFILE_KEY_FILE'),
    'storage_profile_key_file' => env('INFRA_BOOT_STORAGE_PROFILE_KEY_FILE'),
    'probe_client_id_file' => env('INFRA_SYNTHETIC_PROBE_CLIENT_ID_FILE'),
    'probe_client_secret_file' => env('INFRA_SYNTHETIC_PROBE_TOKEN_FILE'),
    'demo_workload_access' => env('INFRA_BOOT_ENABLE_DEMO_ACCESS', false),
    'workload_verifier_token_file' => env('INFRA_WORKLOAD_VERIFIER_TOKEN_FILE'),
    'cdn_verifier_token_file' => env('INFRA_CDN_VERIFIER_TOKEN_FILE'),
    'storage_catalog_origin' => env('INFRA_STORAGE_CATALOG_ORIGIN'),
    'storage_catalog_allow_internal_http' => env('INFRA_STORAGE_CATALOG_ALLOW_INTERNAL_HTTP', false),
    'storage_catalog_token_file' => env('INFRA_STORAGE_CATALOG_TOKEN_FILE'),
    'storage_catalog_application_uuid' => env('INFRA_STORAGE_CATALOG_APPLICATION_UUID'),
    'storage_catalog_shard' => env('INFRA_STORAGE_CATALOG_SHARD'),
    'keyforge_authority_url' => env('INFRA_KEYFORGE_AUTHORITY_URL'),
    'keyforge_authority_token_file' => env('INFRA_KEYFORGE_AUTHORITY_TOKEN_FILE'),
    'keyforge_authority_allow_internal_http' => env('INFRA_KEYFORGE_AUTHORITY_ALLOW_INTERNAL_HTTP', false),
];
