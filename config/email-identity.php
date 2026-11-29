<?php

$plusAliasDomains = array_values(array_filter(array_map(
    static fn (string $domain): string => trim($domain),
    explode(',', (string) env('EMAIL_IDENTITY_PLUS_ALIAS_DOMAINS', 'gmail.com,googlemail.com')),
)));

$providers = [];
$verifiedGmailDomains = ['gmail.com', 'googlemail.com'];

foreach ($plusAliasDomains as $domain) {
    $isVerifiedGmailDomain = in_array(strtolower($domain), $verifiedGmailDomains, true);

    $providers[$domain] = [
        'strip_plus_tag' => true,
        'lowercase_local_part' => $isVerifiedGmailDomain,
        'strip_dots' => $isVerifiedGmailDomain,
        'canonical_domain' => strtolower($domain) === 'googlemail.com' ? 'gmail.com' : null,
    ];
}

return [
    'providers' => $providers,
    'identity_key_algorithm' => 'sha256',
    'legacy_attached_data_types' => ['EMail', 'Email', 'email'],
];
