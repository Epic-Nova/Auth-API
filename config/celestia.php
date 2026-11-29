<?php

return [
    // Static bootstrap surface. Replace with an authoritative registry provider
    // without changing the v1 capability names or Celestia clients.
    'mesh' => [
        'provider_host_instance_id' => env('INFRA_PROVIDER_HOST_INSTANCE_ID'),
        'provider_host_endpoint' => env('INFRA_PROVIDER_HOST_MESH_ENDPOINT'),
        'heartbeat_ttl_seconds' => (int) env('CELESTIA_MESH_HEARTBEAT_TTL', 45),
        'election_nodes' => array_values(array_filter(array_map('trim', explode(',', (string) env('CELESTIA_MESH_ELECTION_NODES', ''))))),
        'election' => [
            'minimum_quorum' => (int) env('CELESTIA_MESH_MINIMUM_QUORUM', 1),
            'criteria' => ['operator_priority', 'health', 'capabilities', 'uptime', 'instance_id'],
        ],
    ],
    'updates' => [
        'channel' => env('CELESTIA_UPDATE_CHANNEL', 'stable'),
        'version' => env('CELESTIA_UPDATE_VERSION', '0.0.0'),
        'package_url' => env('CELESTIA_UPDATE_PACKAGE_URL'),
        'sha256' => env('CELESTIA_UPDATE_SHA256'),
        'signature_url' => env('CELESTIA_UPDATE_SIGNATURE_URL'),
        'minimum_version' => env('CELESTIA_UPDATE_MINIMUM_VERSION', '0.0.0'),
    ],
];
