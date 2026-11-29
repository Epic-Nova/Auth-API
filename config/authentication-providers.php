<?php

use App\Services\Authentication\ProviderContractRelease;
use Illuminate\Support\Str;

$hostedPackages = ProviderContractRelease::read(env('AUTH_PROVIDER_CONTRACT_MANIFEST_FILE'));

return [
    'contract_version' => '1.1.0',

    'experience' => [
        'sign_in' => [
            'enabled' => env('AUTH_SIGN_IN_ENABLED', true),
            'accepted_identifiers' => [
                ['type' => 'email', 'field_type' => 'email', 'autocomplete' => 'email', 'max_length' => 320],
                ['type' => 'profile_id', 'field_type' => 'text', 'autocomplete' => 'off', 'max_length' => 64],
            ],
            'start_path' => '/api/v1/authentication/challenges',
            'generic_provider_options' => array_keys(array_filter(
                $hostedPackages,
                fn (array $package): bool => isset($package['contract']['actions']['start']),
            )),
        ],
        'registration' => [
            'enabled' => false,
            'submit_path' => '/api/v1/registration',
            'fields' => [
                ['id' => 'email', 'type' => 'email', 'required' => true, 'max_length' => 320, 'autocomplete' => 'email'],
                ['id' => 'display_name', 'type' => 'text', 'required' => true, 'max_length' => 64, 'autocomplete' => 'off'],
                ['id' => 'password', 'type' => 'password', 'required' => true, 'min_length' => 12, 'max_length' => 512, 'autocomplete' => 'new-password'],
                ['id' => 'terms_accepted', 'type' => 'checkbox', 'required' => true, 'consent_key' => 'terms'],
            ],
            'consents' => [
                ['id' => 'terms', 'required' => true, 'label_key' => 'auth.registration.terms.label', 'document_key' => 'terms-of-service', 'version' => env('AUTH_TERMS_VERSION', '2026-11-02')],
                ['id' => 'privacy', 'required' => true, 'label_key' => 'auth.registration.privacy.label', 'document_key' => 'privacy-policy', 'version' => env('AUTH_PRIVACY_VERSION', '2026-11-02')],
            ],
            'expires_in_seconds' => 600,
            'attempts' => 3,
            'window_seconds' => 900,
            'region' => env('AUTH_REGISTRATION_REGION'),
            'allowed_redirects' => array_values(array_filter(array_map(
                static fn (string $url): string => trim($url),
                explode(',', (string) env('AUTH_REGISTRATION_ALLOWED_REDIRECTS', '')),
            ))),
        ],
    ],

    'tenants' => [],

    'password_recovery' => [
        'enabled' => env('AUTH_PASSWORD_RECOVERY_ENABLED', false),
        'callbacks_file' => env('AUTH_PASSWORD_RESET_CALLBACKS_FILE'),
    ],

    'gateway' => [
        'origin' => env('AUTH_PROVIDER_GATEWAY_ORIGIN'),
        'token_file' => env('AUTH_PROVIDER_GATEWAY_TOKEN_FILE'),
        'allow_internal_http' => env('AUTH_PROVIDER_GATEWAY_ALLOW_INTERNAL_HTTP', false),
    ],

    'account_settings' => [
        'client_ids' => array_values(array_filter(array_map('trim', explode(',', (string) env('AUTH_ACCOUNT_SETTINGS_CLIENT_IDS', ''))), Str::isUuid(...))),
        'totp_enrollment_enabled' => env('AUTH_ACCOUNT_SETTINGS_TOTP_ENROLLMENT_ENABLED', false),
    ],

    'development_credential_file' => env('AUTH_DEV_PROVIDER_CREDENTIAL_FILE'),

    'authorization_code' => [
        'expires_in_seconds' => 60,
        'single_use' => true,
        'exchange_authentication' => 'confidential-oauth-client',
        'response_modes' => ['identity_only'],
    ],

    'schema' => [
        'implementation_status' => 'challenge-flow',
        'allowed_field_types' => ['text', 'email', 'password', 'otp', 'checkbox', 'select'],
        'allowed_step_types' => ['knowledge', 'possession', 'selection'],
        'allowed_input_modes' => ['text', 'email', 'numeric', 'tel'],
        'allowed_autocomplete_values' => [
            'username',
            'email',
            'current-password',
            'new-password',
            'one-time-code',
            'off',
        ],
        'max_fields_per_step' => 10,
        'labels' => 'i18n-keys-only',
    ],

    'security' => [
        'metadata_policy' => 'allowlist-only',
        'allows_executable_content' => false,
        'allows_remote_components' => false,
        'challenge' => [
            'identifier' => 'opaque-random-128-bit-minimum',
            'correlation' => 'server-bound-to-subject-provider-and-client',
            'expires_in_seconds' => 900,
            'single_use' => true,
            'maximum_attempts' => 5,
        ],
        'replay_protection' => [
            'challenge_consumed_atomically' => true,
            'submission_nonce_required' => true,
            'submission_nonce_single_use' => true,
        ],
        'transport' => [
            'https_required' => true,
            'cors' => 'explicit-origin-allowlist',
            'csrf' => 'required-for-cookie-authentication',
            'credentials' => 'omit-unless-same-origin-cookie-flow',
        ],
        'rate_limit' => [
            'attempts' => 5,
            'window_seconds' => 60,
            'key' => 'provider+subject-hash+client+ip',
            'response_code' => 'auth.rate_limited',
        ],
    ],

    'error_codes' => [
        'auth.invalid_request',
        'auth.invalid_credentials',
        'auth.challenge_expired',
        'auth.challenge_consumed',
        'auth.challenge_mismatch',
        'auth.step_not_available',
        'auth.invalid_code',
        'auth.invalid_profile',
        'auth.no_eligible_profiles',
        'auth.invalid_reset_link',
        'auth.rate_limited',
        'auth.provider_unavailable',
        'auth.invalid_client',
        'auth.invalid_authorization_code',
        'auth.sign_in_disabled',
    ],

    'hosted_packages' => $hostedPackages,
    'providers' => array_map(fn (array $package) => $package['contract'], $hostedPackages),
];
