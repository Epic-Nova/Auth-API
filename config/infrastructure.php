<?php

return [
    'dev_sandbox' => env('INFRA_DEV_SANDBOX'),
    'readiness_enabled' => env('INFRA_AUTH_READINESS_ENABLED', false),
    'auth_shard_identifier' => env('INFRA_BOOT_AUTH_SHARD_ID'),
    'auth_identity_uuid' => env('INFRA_BOOT_AUTH_IDENTITY_UUID'),
    'auth_profile_key_file' => env('INFRA_BOOT_AUTH_PROFILE_KEY_FILE'),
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
