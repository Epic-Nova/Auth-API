<?php

use App\Services\DeveloperAccess;

return [
    // Explicit audience/scope pairs. Trusted privileges are assigned by the operator.
    'oauth' => [
        DeveloperAccess::DEVELOPER => ['nova.apps' => ['com.epicnova.apps.read']],
        DeveloperAccess::TRUSTED => ['nova.apps' => ['com.epicnova.apps.read']],
    ],
    // Fixed deployment settings for portal sessions that carry no routing claims.
    'context' => ['Network' => env('NOVA_NETWORK'), 'Environment' => env('NOVA_ENVIRONMENT'), 'Deployment' => env('NOVA_DEPLOYMENT')],
    'grant_resources_file' => env('NOVA_OAUTH_GRANT_RESOURCES_FILE', '/run/secrets/oauth-grant-resources.json'),
    'field_policies' => [],
];
