<?php

namespace App\Services;

/**
 * @phpstan-type Zone array{id: string, label: string}
 * @phpstan-type Access array{type: string, action: string, scope: string, permission: string, label: string, zones: list<string>}
 */
final class OAuthGrantCatalog
{
    public const string AUDIENCE = 'nova.grants';

    public const string PERSONAL = 'personal';

    public const string NETWORK = 'network';

    public const string SCOPE_PREFIX = 'com.epicnova.oauth.';

    public const string PERMISSION_PREFIX = 'com.epicnova.permissions.oauth.';

    /** @var list<Zone> */
    private const array ZONES = [
        ['id' => self::PERSONAL, 'label' => 'Personal'],
        ['id' => self::NETWORK, 'label' => 'Network'],
    ];

    /** @var array<string, array{zones: list<string>, actions: array<string, string>}> */
    private const array RESOURCES = [
        'identity' => [
            'zones' => [self::PERSONAL],
            'actions' => [
                'read' => 'Read the consenting account ID',
                'email' => 'Read the verified primary email address',
            ],
        ],
        'profile' => [
            'zones' => [self::PERSONAL],
            'actions' => [
                'read' => 'Read the selected personal profile',
                'update' => 'Edit the selected personal profile',
            ],
        ],
        'account' => [
            'zones' => [self::PERSONAL],
            'actions' => [
                'read' => 'Read account status and preferences',
                'preferences' => 'Change account preferences',
            ],
        ],
        'session' => [
            'zones' => [self::PERSONAL],
            'actions' => [
                'read' => 'List active sessions for this account',
                'revoke' => 'Revoke an account session',
            ],
        ],
        'application' => [
            'zones' => [self::PERSONAL, self::NETWORK],
            'actions' => [
                'read' => 'Read application registration metadata',
                'create' => 'Register an application',
                'update' => 'Edit application metadata',
                'rotate' => 'Rotate an application credential',
                'delete' => 'Remove an application registration',
            ],
        ],
        'package' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'View installed packages',
                'download' => 'Download a package artifact',
                'publish' => 'Publish a package version',
                'update' => 'Update package metadata',
                'assign' => 'Assign a package version to a service',
                'delete' => 'Delete a package version',
            ],
        ],
        'registry' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'Read registry configuration and repository metadata',
                'pull' => 'Pull an image from a repository',
                'push' => 'Push an image to a repository',
                'delete' => 'Delete a registry artifact',
                'configure' => 'Change registry configuration',
            ],
        ],
        'server' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'Read server inventory and health',
                'create' => 'Register a server',
                'update' => 'Edit a server profile',
                'restart' => 'Restart a server',
                'delete' => 'Remove a server registration',
            ],
        ],
        'domain' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'Read domain ownership and verification status',
                'register' => 'Register a domain in the network',
                'verify' => 'Verify control of a registered domain',
                'remove' => 'Remove a domain from the network',
            ],
        ],
        'dns' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'Read DNS zones and records',
                'create' => 'Create a DNS record',
                'update' => 'Change a DNS record',
                'delete' => 'Delete a DNS record',
                'delegate' => 'Change a child zone delegation',
            ],
        ],
        'vpn' => [
            'zones' => [self::PERSONAL, self::NETWORK],
            'actions' => [
                'read' => 'Read VPN device assignments',
                'issue' => 'Issue a WireGuard device profile',
                'revoke' => 'Revoke a WireGuard device profile',
            ],
        ],
        'site' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'Read website configuration and release status',
                'create' => 'Register a website',
                'update' => 'Change website settings',
                'deploy' => 'Deploy a website release',
                'delete' => 'Remove a website registration',
            ],
        ],
        'mail' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'Read mail domain and mailbox metadata',
                'domain' => 'Provision an approved mail domain',
                'create' => 'Create a mailbox',
                'reset' => 'Reset a mailbox password',
                'delete' => 'Delete a mailbox',
            ],
        ],
        'service' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'Read service configuration and runtime health',
                'deploy' => 'Deploy a service revision',
                'configure' => 'Change service runtime settings',
                'restart' => 'Restart a service',
                'scale' => 'Change the service replica count',
                'route' => 'Change service routing',
            ],
        ],
        'network' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'Read network topology and status',
                'plan' => 'Edit a network plan draft',
                'update' => 'Change network settings',
                'members' => 'List network members',
                'invite' => 'Invite a network member',
                'remove-member' => 'Remove a network member',
                'roles' => 'Read network role assignments',
                'assign-role' => 'Assign a network role',
                'revoke-role' => 'Revoke a network role',
                'audit' => 'Read network audit events',
            ],
        ],
        'certificate' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'Read public certificate metadata',
                'issue' => 'Issue a certificate',
                'renew' => 'Renew a certificate',
                'revoke' => 'Revoke a certificate',
            ],
        ],
        'backup' => [
            'zones' => [self::NETWORK],
            'actions' => [
                'read' => 'Read backup inventory and status',
                'create' => 'Create a backup',
                'restore' => 'Restore a backup',
            ],
        ],
    ];

    /** @return array{zones: list<Zone>, access: list<Access>} */
    public static function document(): array
    {
        return ['zones' => self::ZONES, 'access' => self::access()];
    }

    /** @return list<Access> */
    public static function access(): array
    {
        $rows = [];
        foreach (self::RESOURCES as $type => $resource) {
            foreach ($resource['actions'] as $action => $label) {
                $rows[] = self::definition($type, $action, $label, $resource['zones']);
            }
        }

        return $rows;
    }

    /** @return Access|null */
    public static function find(string $type, string $action): ?array
    {
        $resource = self::RESOURCES[$type] ?? null;
        $label = $resource['actions'][$action] ?? null;

        return $label === null ? null : self::definition($type, $action, $label, $resource['zones']);
    }

    /**
     * @param  list<string>  $zones
     * @return Access
     */
    private static function definition(string $type, string $action, string $label, array $zones): array
    {
        $suffix = $type.'.'.$action;

        return [
            'type' => $type,
            'action' => $action,
            'scope' => self::SCOPE_PREFIX.$suffix,
            'permission' => self::PERMISSION_PREFIX.$suffix,
            'label' => $label,
            'zones' => $zones,
        ];
    }
}
