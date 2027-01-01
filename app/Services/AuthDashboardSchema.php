<?php

namespace App\Services;

use App\Http\Controllers\v1\ApprovalEntityController;
use App\Models\Authentication\AttachmentTarget;

final class AuthDashboardSchema
{
    public static function document(): array
    {
        return ['version' => 1, 'sections' => [
            self::accounts(),
            self::section('invitations', 'Invitations', [
                self::list('accounts.invitations.list', 'Pending accounts', 'invitations', [
                    'email' => 'Email address', 'roles' => 'Roles', 'state' => 'Status', 'expires_at' => 'Expires',
                ]),
                self::action('accounts.invitations.issue', 'Pre-register account', 'create', [], null, [
                    self::field('email', 'Email address'), self::field('roles', 'Roles on activation'),
                    self::field('replace', 'Replace existing invitation'),
                ]),
                self::action('accounts.invitations.revoke', 'Revoke code', 'remove', ['id' => 'id']),
            ]),
            self::profiles(),
            self::section('sessions', 'Security log', [
                self::list('authentication.audit.updates', 'Recent changes', 'update_logs', [
                    'UpdatedTable' => 'Resource', 'UpdatedField' => 'Field', 'UpdatedAt' => 'Changed', 'AuthenticatableIdentifier' => 'Identity', 'UpdateMadeBy' => 'Actor',
                ]) + ['fields' => [self::field('authenticatable_identifier', 'Account or application ID')]],
            ]),
            self::section('access-sessions', 'Access sessions', [
                self::list('authentication.tokens.list', 'View sessions', 'issued_tokens', [
                    'IssuedTokenJTI' => 'Session', 'TokenState' => 'State', 'IssuedAt' => 'Issued', 'TokenExpiry' => 'Expires', 'IssuedToAuthenticatable' => 'Identity',
                ]) + ['fields' => [self::field('authenticatable_identifier', 'Account or application ID')]],
                self::action('authentication.tokens.revoke', 'Revoke session', 'remove', ['jti' => 'IssuedTokenJTI']),
                self::action('authentication.tokens.revoke-all', 'Revoke all sessions', 'remove', ['authenticatable_identifier' => 'IssuedToAuthenticatable']),
            ]),
            self::bans(),
            self::roles(),
            self::scopes(),
            self::permissions(),
            self::shards(),
            self::serverProfiles(),
            self::oauthManagement(),
            self::providers(),
            self::approvals(),
            self::attachableData(),
            self::temporaryAttachments(),
        ]];
    }

    private static function oauthManagement(): array
    {
        $id = ['client' => 'client_id'];
        $fields = [
            self::field('name', 'Client name'),
            self::field('scopes', 'Allowed scopes'),
            self::field('audiences', 'Allowed audiences'),
            self::field('ttl_seconds', 'Token lifetime in seconds'),
            self::field('client_secret', 'Client secret (32–72 characters)'),
        ];

        return self::section('oauth-management', 'OAuth Management', [
            self::list('oauth-management.clients.list', 'OAuth clients', 'data', [
                'name' => 'Client', 'client_id' => 'Client ID', 'active' => 'Active',
            ]),
            self::action('oauth-management.clients.show', 'Client details', 'detail', $id, 'client') + [
                'showInActions' => false,
                'columns' => [
                    ['key' => 'scopes', 'label' => 'Allowed scopes'],
                    ['key' => 'audiences', 'label' => 'Allowed audiences'],
                    ['key' => 'ttl_seconds', 'label' => 'Token lifetime in seconds'],
                ],
            ],
            self::action('oauth-management.clients.create', 'Create client', 'create', [], 'client', $fields),
            self::action('oauth-management.clients.update', 'Edit client', 'update', $id, 'client', [
                ...$fields, self::field('active', 'Active'),
            ]),
            self::action('oauth-management.clients.delete', 'Delete client', 'remove', $id),
        ]);
    }

    private static function accounts(): array
    {
        $account = ['account_identifier' => 'Identifier'];
        $id = ['id' => 'Identifier'];

        return self::section('accounts', 'Nova ID accounts', [
            self::list('accounts.list', 'Accounts', 'data', ['Identifier' => 'Account ID', 'profile_name' => 'Profile name',
                'profile_identifier' => 'Profile ID', 'closed_at' => 'Closed']),
            self::action('accounts.lookup', 'Find account', 'detail', $account, 'account'),
            self::action('accounts.show', 'Account details', 'detail', $id, 'account'),
            self::action('accounts.update', 'Edit account status', 'update', $id, 'account', [
                self::field('ClosedAt', 'Closure date', 'datetime'), self::field('PurgeAfter', 'Scheduled deletion', 'datetime'),
            ]),
            self::action('accounts.delete', 'Delete account', 'remove', $id),
            self::action('accounts.roles.list', 'View account roles', 'detail', $id, 'roles'),
            self::action('accounts.roles.assign', 'Add role', 'action', $id, null, [self::field('role_identifier', 'Role identifier')]),
            self::action('bans.create', 'Ban account', 'create', ['authenticatable_identifier' => 'Identifier'], 'ban', self::banFields()),
            self::action('bans.list', 'View account bans', 'detail', ['authenticatable_identifier' => 'Identifier'], 'bans')
                + ['accountPanel' => ['description' => 'Review bans recorded for this account.']]
                + self::columns(['BanIdentifier' => 'Ban ID', 'BanType' => 'Type', 'BanStatus' => 'Status',
                    'BanReason' => 'Reason', 'BanExpires' => 'Expires']),
            self::action('profiles.list', 'View profiles', 'detail', $account, 'profiles'),
            self::action('profiles.create', 'Create profile', 'create', $account, 'profile', self::profileFields()),
            self::action('authentication-providers.attachments.list', 'Sign-in methods', 'detail',
                ['authenticatable_identifier' => 'Identifier'], 'attached_providers') + [
                    'accountPanel' => [
                        'description' => 'The account owner can enroll and manage sign-in methods in their Nova ID account settings.',
                        'selfService' => 'account-settings',
                    ],
                    'columns' => [
                        ['key' => 'authentication_provider.ProviderFriendlyIdentifier', 'label' => 'Provider'],
                        ['key' => 'ProviderState', 'label' => 'Enrollment status'],
                        ['key' => 'bIsPrimary', 'label' => 'Primary'],
                    ],
                ],
            self::action('accounts.notes.list', 'View account notes', 'detail', $account, 'notes'),
            self::action('accounts.notes.create', 'Add account note', 'create', $account, 'note', [self::field('note', 'Note', 'textarea')]),
            self::action('accounts.notes.lookup', 'Find account note', 'detail', ['note_identifier' => 'AccountNoteIdentifier'], 'note')
                + self::columns(['identifier' => 'Note ID', 'account_identifier' => 'Account ID']),
            self::action('accounts.notes.update', 'Edit account note', 'update', ['note_identifier' => 'AccountNoteIdentifier'], 'note', [self::field('note', 'Note', 'textarea')]),
            self::action('accounts.notes.delete', 'Delete account note', 'remove', ['note_identifier' => 'AccountNoteIdentifier']),
        ]);
    }

    private static function profiles(): array
    {
        return self::section('profiles', 'Profiles', [
            self::list('profiles.list', 'Account profiles', 'profiles', ['ProfileIdentifier' => 'Profile ID',
                'ProfileName' => 'Name', 'ProfileHashtagIdentifier' => 'Hashtag', 'ProfileNickname' => 'Display name', 'ProfileStatus' => 'Status'])
                + ['fields' => [self::field('account_identifier', 'Account ID')]],
            self::action('profiles.lookup', 'Find profile', 'detail', ['profile_identifier' => 'ProfileIdentifier'], 'profile'),
            self::action('profiles.show', 'Profile details', 'detail', ['id' => 'ProfileIdentifier'], 'profile'),
            self::action('profiles.create', 'Create profile', 'create', [], 'profile', [self::field('account_identifier', 'Account ID'), ...self::profileFields()]),
            self::action('profiles.update', 'Edit profile', 'update', ['id' => 'ProfileIdentifier'], 'profile', [
                ...self::profileFields(), self::field('is_public', 'Public'), self::field('is_searchable', 'Searchable'),
                self::field('is_verified', 'Verified'), self::field('is_deletable', 'Can be deleted'),
            ]),
            self::action('profiles.reservations.lookup', 'Check reservation', 'detail', ['profile_identifier' => 'ProfileIdentifier'], 'reserved'),
            self::action('profiles.reservations.create', 'Reserve profile', 'create', ['profile_identifier' => 'ProfileIdentifier'], 'reserved', [self::field('reserved_by', 'Reserved by')]),
            self::action('profiles.reservations.delete', 'Release reservation', 'remove', ['profile_identifier' => 'ProfileIdentifier']),
            self::action('profiles.rejections.lookup', 'Check rejection', 'detail', ['profile_identifier' => 'ProfileIdentifier'], 'rejected'),
            self::action('profiles.rejections.create', 'Reject profile', 'create', ['profile_identifier' => 'ProfileIdentifier'], 'rejected', [
                self::field('rejection_reason', 'Rejection reason', 'textarea'),
            ]),
            self::action('profiles.rejections.delete', 'Clear rejection', 'remove', ['profile_identifier' => 'ProfileIdentifier']),
            self::action('profiles.delete', 'Delete profile', 'remove', ['id' => 'ProfileIdentifier']),
        ]);
    }

    private static function bans(): array
    {
        $id = ['id' => 'BanIdentifier'];
        $ban = ['ban_identifier' => 'BanIdentifier'];
        $appeal = ['appeal_identifier' => 'BannedAuthenticatableAppealIdentifier'];
        $evidence = ['evidence_identifier' => 'BannedAuthenticatableEvidenceIdentifier'];

        return self::section('bans', 'Bans', [
            self::list('bans.list', 'Ban records', 'bans', ['BanIdentifier' => 'Ban',
                'BannedAuthenticatable' => 'Identity', 'BanType' => 'Ban type', 'BanStatus' => 'Status', 'BanReason' => 'Reason', 'BanExpires' => 'Expires'])
                + ['fields' => [self::field('authenticatable_identifier', 'Account or application ID')]],
            self::action('bans.show', 'View ban record', 'detail', $id, 'ban'),
            self::action('bans.lookup', 'Find ban', 'detail', $ban, 'ban'),
            self::action('bans.create', 'Create ban', 'create', [], 'ban', [self::field('authenticatable_identifier', 'Account or application ID'), ...self::banFields()]),
            self::action('bans.update', 'Edit ban', 'update', $id, 'ban', self::banFields(forUpdate: true)),
            self::action('bans.delete', 'Lift ban', 'remove', $id),
            self::action('bans.appeals.list', 'View appeals', 'detail', $ban, 'appeals'),
            self::action('bans.appeals.lookup', 'Find appeal', 'detail', $appeal, 'appeal'),
            self::action('bans.appeals.create', 'Record appeal', 'create', $ban, 'appeal', [self::field('appeal_reason', 'Reason', 'textarea')]),
            self::action('bans.appeals.update', 'Edit appeal', 'update', $appeal, 'appeal', [
                self::field('appeal_reason', 'Reason', 'textarea'),
                self::field('appeal_status', 'Decision', 'select', [
                    ['value' => 'Pending', 'label' => 'Pending'], ['value' => 'Approved', 'label' => 'Approved'], ['value' => 'Denied', 'label' => 'Denied'],
                ]),
                self::field('decision_reason', 'Decision reason', 'textarea'),
            ]),
            self::action('bans.appeals.delete', 'Delete appeal', 'remove', $appeal),
            self::action('bans.evidence.list', 'View evidence', 'detail', $ban, 'evidences'),
            self::action('bans.evidence.lookup', 'Find evidence', 'detail', $evidence, 'evidence'),
            self::action('bans.evidence.create', 'Add evidence', 'create', $ban, 'evidence', [self::field('evidence_uri', 'Evidence URL')]),
            self::action('bans.evidence.update', 'Edit evidence', 'update', $evidence, 'evidence', [self::field('evidence_uri', 'Evidence URL')]),
            self::action('bans.evidence.delete', 'Delete evidence', 'remove', $evidence),
        ]);
    }

    private static function roles(): array
    {
        $id = ['id' => 'RoleIdentifier'];

        return self::section('roles', 'Roles', [
            self::list('authorisation.roles.list', 'Roles', 'roles', ['RoleIdentifier' => 'Role', 'ParentRoleIdentifier' => 'Parent role']),
            self::action('authorisation.roles.lookup', 'Find role', 'detail', [], 'role', [self::field('role_identifier', 'Role ID')])
                + self::columns(['identifier' => 'Role ID', 'name' => 'Name']),
            self::action('authorisation.roles.show', 'Role and relationships', 'detail', $id, 'role') + ['showInActions' => false, 'columns' => [
                ['key' => 'RoleIdentifier', 'label' => 'Role ID'],
                ['key' => 'parent_role_identifier', 'label' => 'Parent role'],
                ['key' => 'permission_identifiers', 'label' => 'Permissions'],
                ['key' => 'scope_identifiers', 'label' => 'Scopes'],
                ['key' => 'shard_identifiers', 'label' => 'Shards'],
                ['key' => 'permission_collection_identifiers', 'label' => 'Permission collections'],
            ]],
            self::action('authorisation.roles.create', 'Create role', 'create', [], 'role', [
                self::field('role_identifier', 'Role ID'), self::field('parent_role_identifier', 'Parent role'),
            ]),
            self::action('authorisation.roles.update', 'Edit role and relationships', 'update', $id, 'role', [
                self::field('parent_role_identifier', 'Parent role'),
                self::field('permission_identifiers', 'Permission IDs'),
                self::field('scope_identifiers', 'Scope IDs'),
                self::field('shard_identifiers', 'Shard IDs'),
                self::field('permission_collection_identifiers', 'Permission collection IDs'),
            ]),
            self::action('authorisation.roles.delete', 'Delete role', 'remove', $id),
        ]);
    }

    private static function scopes(): array
    {
        $id = ['scope_identifier' => 'ScopeIdentifier'];
        $fields = [self::field('scope_shard', 'Shard ID'), self::field('is_active', 'Active'),
            self::field('scope_description', 'Description', 'textarea')];

        return self::section('scopes', 'Scopes', [
            self::list('authorisation.scopes.list', 'Scopes', 'scopes', ['ScopeIdentifier' => 'Scope', 'ScopeShard' => 'Shard',
                'ScopeDescription' => 'Description', 'bIsActive' => 'Active']),
            self::action('authorisation.scopes.lookup', 'Scope details', 'detail', $id, 'scope'),
            self::action('authorisation.scopes.create', 'Create scope', 'create', [], 'scope', [self::field('scope_identifier', 'Scope ID'), ...$fields]),
            self::action('authorisation.scopes.update', 'Edit scope', 'update', $id, 'scope', $fields),
            self::action('authorisation.scopes.delete', 'Delete scope', 'remove', $id),
        ]);
    }

    private static function permissions(): array
    {
        $id = ['permission_identifier' => 'PermissionIdentifier'];
        $fields = [self::field('permission_description', 'Description', 'textarea'),
            self::field('parent_permission', 'Parent permission'), self::field('permission_scope', 'Scope ID'),
            self::field('is_active', 'Active')];

        return self::section('permissions', 'Permissions', [
            self::list('authorisation.permissions.list', 'Permissions', 'permissions', ['PermissionIdentifier' => 'Permission',
                'PermissionScope' => 'Scope', 'PermissionDescription' => 'Description', 'bIsActive' => 'Active']),
            self::action('authorisation.permissions.lookup', 'Permission details', 'detail', $id, 'permission'),
            self::action('authorisation.permissions.create', 'Create permission', 'create', [], 'permission', [self::field('permission_identifier', 'Permission ID'), ...$fields]),
            self::action('authorisation.permissions.update', 'Edit permission', 'update', $id, 'permission', $fields),
            self::action('authorisation.permissions.delete', 'Delete permission', 'remove', $id),
        ]);
    }

    private static function shards(): array
    {
        $id = ['id' => 'ShardIdentifier'];
        $fields = [self::field('shard_description', 'Description', 'textarea'), self::field('is_active', 'Active'),
            self::field('enable_parent_shard_inheritance', 'Inherit parent shard'),
            self::field('is_application_programming_interface', 'API profile'),
            self::field('shard_public_key', 'Public profile key', 'textarea')];

        return self::section('shards', 'Shard profiles', [
            self::list('shards.list', 'Shard profiles', 'shards', ['ShardIdentifier' => 'Shard', 'ShardDescription' => 'Description',
                'bApplicationProgrammingInterface' => 'API', 'bIsActive' => 'Active']),
            self::action('shards.show', 'Shard details', 'detail', $id, 'shard'),
            self::action('shards.lookup', 'Find shard', 'detail', ['shard_identifier' => 'ShardIdentifier'], 'shard'),
            self::action('shards.create', 'Create shard', 'create', [], 'shard', [self::field('shard_identifier', 'Shard ID'), ...$fields]),
            self::action('shards.update', 'Edit shard', 'update', $id, 'shard', $fields),
            self::action('shards.delete', 'Delete unbound shard', 'remove', $id),
        ]) + ['help' => [
            'title' => 'Shard profiles and server shard profiles',
            'paragraphs' => [
                'A shard profile is a record in the Auth API. It describes a shard and its settings, such as its identifier and whether it is active. A shard can exist without a hosted service.',
                'A server shard profile is a shard linked to an Application identity. It contains settings for a hosted service, such as VPN access, RabbitMQ and scaling. Multiple instances of that service can share the same profile.',
                'Use the upper list to manage shard records. Use Server Shard Profiles below to configure hosted services and see their published instances.',
            ],
        ]];
    }

    private static function serverProfiles(): array
    {
        $application = ['application' => 'application_id'];
        $settings = [
            self::field('description', 'Description', 'textarea'),
            self::field('public_key', 'PEM public key', 'textarea'),
            self::field('active', 'Active'),
            self::field('api', 'API profile'),
            self::field('inherit_parent', 'Inherit parent shard'),
            self::field('vpn_access', 'VPN access', 'select', [
                ['value' => 'private', 'label' => 'Private network'],
                ['value' => 'public', 'label' => 'Public network'],
                ['value' => 'both', 'label' => 'Both networks'],
            ]),
            self::field('vpn_memberships', 'VPN memberships'),
            self::field('rabbit_public_inbox', 'RabbitMQ public inbox'),
            self::field('rabbit_private_queue', 'RabbitMQ private queue'),
        ];
        $attached = ['AttachedOnIdentifier' => 'AttachedOnIdentifier', 'AttachedOn' => 'AttachedOn', 'AttachedDataType' => 'AttachedDataType'];
        $temporary = ['TemporarilyAttachedDataIdentifier' => 'TemporarilyAttachedDataIdentifier'];

        return self::section('server-profiles', 'Server Shard Profiles', [
            self::list('network-admin.server-profiles.list', 'Server profiles', 'data', [
                'label' => 'Server profile', 'application_id' => 'Application ID', 'service' => 'Service', 'active' => 'Active',
            ]),
            self::action('network-admin.applications.list', 'Owned applications', 'detail', [], 'data') + self::columns([
                'application_id' => 'Application ID', 'shard_id' => 'Shard ID', 'shard_active' => 'Active',
            ]),
            self::action('network-admin.mesh.snapshot', 'Mesh health', 'detail', [], 'instances') + self::columns([
                'instance_id' => 'Instance', 'health' => 'Health', 'expires_at' => 'Lease expires',
            ]),
            self::action('network-admin.server-profiles.show', 'Server profile settings', 'detail', $application, 'profile') + self::columns([
                'description' => 'Description', 'public_key' => 'PEM public key', 'api' => 'API profile',
                'inherit_parent' => 'Inherit parent shard', 'vpn_access' => 'VPN access', 'vpn_memberships' => 'VPN memberships',
                'rabbit_public_inbox' => 'RabbitMQ public inbox', 'rabbit_private_queue' => 'RabbitMQ private queue',
                'route_prefix' => 'Public route', 'package_registry' => 'Package registry',
                'scaling' => 'Scaling policy', 'bootstrap' => 'Bootstrap settings',
            ]),
            self::action('network-admin.server-profiles.create', 'Create server profile', 'create', [], 'profile', [
                self::field('application_id', 'Owned Application ID'), self::field('shard_id', 'New Shard identifier'), ...$settings,
            ]),
            self::action('network-admin.server-profiles.create-hosted', 'Create profile for service', 'create', ['service' => 'unconfigured_service'], 'profile', [
                self::field('shard_id', 'New Shard identifier'), ...$settings,
            ]),
            self::action('network-admin.server-profiles.update', 'Edit server profile', 'update', $application, 'profile', $settings),
            self::action('network-admin.server-profiles.attachments', 'Attached Data', 'detail', $application, 'data') + self::columns([
                'AttachedDataType' => 'Data type', 'AttachedData' => 'Value', 'bIsPrimary' => 'Primary',
            ]),
            self::action('network-admin.server-profiles.temporary', 'Temporary Attached Data', 'detail', $application, 'data') + self::columns([
                'AttachedDataType' => 'Data type', 'TemporarilyAttachedData' => 'Value', 'ExpiresAt' => 'Expires',
            ]),
            self::action('attachable-data.values.attach', 'Edit attached value', 'action', $attached, 'attached_data', [
                self::field('AttachedData', 'Value', 'textarea'), self::field('bIsPrimary', 'Primary value'),
            ]),
            self::action('attachable-data.values.detach', 'Detach value', 'remove', $attached),
            self::action('attachable-data.temporary.update', 'Edit temporary value', 'update', $temporary, 'temporary_attached_data', [
                self::field('TemporarilyAttachedData', 'Value', 'textarea'), self::field('ExpiresAt', 'Expires', 'datetime'),
            ]),
            self::action('attachable-data.temporary.detach', 'Detach temporary value', 'remove', $temporary),
        ]) + ['parent' => 'shards'];
    }

    private static function providers(): array
    {
        $id = ['id' => 'AuthenticationProviderIdentifier'];
        $fields = [self::field('provider_description', 'Description', 'textarea'), self::field('can_user_login', 'Sign-in enabled')];
        $identity = self::field('authenticatable_identifier', 'Account or application ID');
        $attachment = self::field('attachment_id', 'Provider link ID');
        $settings = [self::field('is_primary', 'Primary provider'), self::field('provider_data', 'Provider settings')];

        return self::section('authentication-providers', 'Authentication providers', [
            self::list('authentication-providers.list', 'Provider definitions', 'providers', ['AuthenticationProviderIdentifier' => 'Provider ID',
                'ProviderFriendlyIdentifier' => 'Provider', 'ProviderState' => 'Status', 'bCanUserLoginWithProvider' => 'Sign-in enabled']),
            self::action('authentication-providers.lookup', 'Find provider', 'detail', [], 'provider', [
                self::field('provider_identifier', 'Provider ID or name'),
            ]) + self::columns(['identifier' => 'Provider ID', 'friendly_identifier' => 'Provider']),
            self::action('authentication-providers.show', 'Provider details', 'detail', $id, 'provider'),
            self::action('authentication-providers.create', 'Create definition', 'create', [], 'provider', [
                self::field('provider_friendly_identifier', 'Provider name'), ...$fields,
            ]),
            self::action('authentication-providers.update', 'Edit definition', 'update', $id, 'provider', $fields),
            self::action('authentication-providers.delete', 'Delete definition', 'remove', $id),
            self::action('authentication.bootstrap', 'Sign-in settings', 'detail', [], 'sign_in', [self::field('tenant', 'Tenant')])
                + self::columns(['enabled' => 'Enabled', 'accepted_identifiers' => 'Accepted identifiers', 'start_path' => 'Sign-in path']),
            self::action('authentication-providers.contracts', 'Sign-in contracts', 'detail', [], 'providers', [self::field('provider', 'Provider ID')]),
            self::action('authentication-providers.attachments.list', 'Providers linked to an identity', 'detail', [], 'attached_providers', [$identity]),
            self::action('authentication-providers.attachments.create', 'Link provider', 'create', ['provider_identifier' => 'AuthenticationProviderIdentifier'], 'attached', [$identity, ...$settings]),
            self::action('authentication-providers.attachments.update', 'Edit linked provider', 'update', [], 'attached', [
                $attachment, ...$settings, self::field('provider_state', 'Status', 'select', [
                    ['value' => 'Unverified', 'label' => 'Unverified'], ['value' => 'Verified', 'label' => 'Verified'], ['value' => 'Disabled', 'label' => 'Disabled'],
                ]),
            ]),
            self::action('authentication-providers.attachments.delete', 'Unlink provider', 'remove', [], null, [$attachment]),
            self::action('authentication-providers.blacklist.list', 'Blocked scripts', 'detail', [], 'blacklist', [$identity]),
            self::action('authentication-providers.blacklist.create', 'Block script', 'create', [], 'blacklisted', [$identity, self::field('script_name', 'Script name')]),
            self::action('authentication-providers.blacklist.delete', 'Unblock script', 'remove', [], null, [self::field('blacklist_id', 'Block ID')]),
        ]);
    }

    private static function approvals(): array
    {
        $id = ['id' => 'ApprovalEntityIdentifier'];
        $entity = ['entity_identifier' => 'ApprovalEntityIdentifier'];
        $identity = self::field('authenticatable_identifier', 'Account or application ID');
        $dataId = self::field('data_id', 'Approval record ID');
        $data = self::field('entity_data', 'Approval data');
        $fields = [self::field('entity_api_url', 'HTTPS endpoint'), self::field('request_type', 'Request type', 'select',
            array_map(static fn (string $type): array => ['value' => $type, 'label' => $type], ApprovalEntityController::REQUEST_TYPES))];

        return self::section('approval-entities', 'Approvals', [
            self::list('approval-entities.list', 'Approval definitions', 'entities', ['ApprovalEntityIdentifier' => 'Approval ID',
                'ApprovalEntityAPIURL' => 'Endpoint', 'RequestType' => 'Request type']),
            self::action('approval-entities.lookup', 'Find approval', 'detail', [], 'entity', [self::field('entity_identifier', 'Approval ID')])
                + self::columns(['identifier' => 'Approval ID', 'api_url' => 'Endpoint', 'request_type' => 'Request type']),
            self::action('approval-entities.show', 'Approval details', 'detail', $id, 'entity'),
            self::action('approval-entities.create', 'Create approval definition', 'create', [], 'entity', $fields),
            self::action('approval-entities.update', 'Edit definition', 'update', $id, 'entity', $fields),
            self::action('approval-entities.delete', 'Delete definition', 'remove', $id),
            self::action('approval-entities.data.list', 'Approval data for an identity', 'detail', $entity, 'data', [$identity]),
            self::action('approval-entities.data.create', 'Add approval data', 'create', $entity, 'data', [$identity, $data]),
            self::action('approval-entities.data.update', 'Edit approval data', 'update', [], 'data', [$dataId, $data]),
            self::action('approval-entities.data.delete', 'Delete approval data', 'remove', [], null, [$dataId]),
        ]);
    }

    private static function attachableData(): array
    {
        $type = ['AttachableDataName' => 'AttachableDataName'];
        $target = self::attachmentTarget();
        $binding = ['AttachedDataType' => 'AttachableDataName'];
        $fields = [
            self::field('AttachableForType', 'Target types'),
            self::field('AuthenticationType', 'Authentication', 'select', [
                ['value' => 'NoAuthenticationNeeded', 'label' => 'None'],
                ['value' => 'NeedsAuthentication', 'label' => 'Sign-in'],
                ['value' => 'NeedsApproval', 'label' => 'Approval'],
                ['value' => 'NeedsApprovalAndAuthentication', 'label' => 'Approval and sign-in'],
            ]),
            self::field('MultiFactorAuthenticationType', 'Additional factor', 'select', [
                ['value' => 'NoMultiFactorAuthenticationNeeded', 'label' => 'None'],
                ['value' => 'UseMultiFactorIfAvailable', 'label' => 'When available'],
                ['value' => 'ForceMultiFactor', 'label' => 'Required'],
            ]),
            self::field('AuthenticationAndOrApprovalOn', 'Actions requiring verification'),
            self::field('AuthenticationProviderIdentifier', 'Provider ID'),
            self::field('ApprovalEntityIdentifier', 'Approval ID'),
            self::field('AttachmentPossibility', 'Allowed attachment stages'),
            self::field('bIsUnique', 'Unique value'), self::field('bCanHaveMultiple', 'Allow multiple values'),
            self::field('MaxAllowedCharacters', 'Maximum characters'), self::field('bInvertSafeList', 'Invert safe list'),
            self::field('bUseSafeList', 'Use safe list'), self::field('SafeList', 'Safe list', 'textarea'),
            self::field('ValueMatch', 'Match pattern'),
            self::field('ValueMatchType', 'Match type', 'select', [
                ['value' => 'NoMatchType', 'label' => 'None'], ['value' => 'Contains', 'label' => 'Contains'],
                ['value' => 'StartsWith', 'label' => 'Starts with'], ['value' => 'EndsWith', 'label' => 'Ends with'],
                ['value' => 'RegExp', 'label' => 'Regular expression'],
            ]),
            self::field('AccessType', 'Access', 'select', [
                ['value' => 'PublicAvailable', 'label' => 'Public'],
                ['value' => 'NeedsAuthentication', 'label' => 'Sign-in required'],
                ['value' => 'NeedsExtraMultiFactorAuthenticationIfAvailable', 'label' => 'Additional factor required'],
                ['value' => 'TrustedApplicationsOnly', 'label' => 'Trusted applications'],
                ['value' => 'NoAccess', 'label' => 'Blocked'],
            ]),
        ];

        return self::section('attachable-data', 'Data rules', [
            self::list('attachable-data.types.list', 'Definitions', 'attachable_data', ['AttachableDataName' => 'Data type',
                'AccessType' => 'Access', 'AttachableForType' => 'Target types']),
            self::action('attachable-data.types.lookup', 'Rules and visible data', 'detail', $type, 'attachable_data'),
            self::action('attachable-data.types.create', 'Create data type', 'create', [], 'attachable_data', [self::field('AttachableDataName', 'Data type'), ...$fields]),
            self::action('attachable-data.types.update', 'Edit data type', 'update', $type, 'attachable_data', $fields),
            self::action('attachable-data.types.delete', 'Delete data type', 'remove', $type),
            self::action('attachable-data.values.attach', 'Attach value', 'action', $binding, 'attached_data', [
                ...$target, self::field('AttachedData', 'Value', 'textarea'), self::field('bIsPrimary', 'Primary value'),
            ]),
            self::action('attachable-data.values.detach', 'Detach value', 'remove', $binding, null, $target),
        ]);
    }

    private static function attachmentTarget(): array
    {
        $types = array_filter(AttachmentTarget::cases(), static fn (AttachmentTarget $case): bool => $case !== AttachmentTarget::AuthenticationProvider);

        return [
            self::field('AttachedOnIdentifier', 'Target ID'),
            self::field('AttachedOn', 'Target type', 'select', array_map(
                static fn (AttachmentTarget $case): array => ['value' => $case->value, 'label' => $case->value], array_values($types))),
        ];
    }

    private static function temporaryAttachments(): array
    {
        $target = [...self::attachmentTarget(), self::field('AttachedDataType', 'Data type')];
        $value = [self::field('TemporarilyAttachedData', 'Value', 'textarea'), self::field('ExpiresAt', 'Expires', 'datetime')];
        $id = ['TemporarilyAttachedDataIdentifier' => 'TemporarilyAttachedDataIdentifier'];

        return self::section('temporary-attachments', 'Temporary attachments', [
            self::list('attachable-data.temporary.list', 'Temporary values', 'temporary_attached_data', [
                'AttachedDataType' => 'Data type', 'AttachedOn' => 'Target type', 'AttachedOnIdentifier' => 'Target ID',
                'TemporarilyAttachedDataIdentifier' => 'Attachment ID', 'ExpiresAt' => 'Expires',
            ]) + ['fields' => $target],
            self::action('attachable-data.temporary.attach', 'Add temporary value', 'create', [], 'temporary_attached_data', [...$target, ...$value]),
            self::action('attachable-data.temporary.update', 'Edit temporary value', 'update', $id, 'temporary_attached_data', $value),
            self::action('attachable-data.temporary.detach', 'Detach temporary value', 'remove', $id),
        ]) + ['parent' => 'attachable-data'];
    }

    private static function profileFields(): array
    {
        return [self::field('profile_name', 'Profile name'), self::field('profile_hashtag_identifier', 'Hashtag (4 characters)'),
            self::field('profile_nickname', 'Display name')];
    }

    private static function banFields(bool $forUpdate = false): array
    {
        return [
            self::field('ban_reason', 'Ban reason', 'textarea'),
            self::field('ban_type', 'Ban type', 'select', [
                ['value' => 'Permanent', 'label' => 'Permanent'], ['value' => 'Temporary', 'label' => 'Temporary'],
                ['value' => 'PermanentWithAppeal', 'label' => 'Permanent, appeal allowed'],
                ['value' => 'TemporaryWithAppeal', 'label' => 'Temporary, appeal allowed'], ['value' => 'Shadow', 'label' => 'Shadow ban'],
            ]),
            self::field('ban_expires', 'Expiration date', 'datetime'),
            ...($forUpdate ? [self::field('ban_status', 'Status', 'select', [
                ['value' => 'Active', 'label' => 'Active'], ['value' => 'Expired', 'label' => 'Lifted'],
            ])] : []),
        ];
    }

    private static function section(string $id, string $label, array $operations): array
    {
        return ['id' => $id, 'label' => $label, 'operations' => $operations];
    }

    private static function list(string $operation, string $label, string $resultPath, array $columns): array
    {
        return self::action($operation, $label, 'list', [], $resultPath) + self::columns($columns);
    }

    private static function columns(array $columns): array
    {
        return [
            'columns' => array_map(static fn (string $key, string $heading): array => ['key' => $key, 'label' => $heading],
                array_keys($columns), array_values($columns)),
        ];
    }

    private static function action(string $operation, string $label, string $kind, array $bindings = [], ?string $resultPath = null, array $fields = []): array
    {
        return ['operation' => $operation, 'label' => $label, 'kind' => $kind]
            + ($resultPath === null ? [] : ['resultPath' => $resultPath])
            + ($bindings === [] ? [] : ['bindings' => $bindings])
            + ($fields === [] ? [] : ['fields' => $fields]);
    }

    private static function field(string $name, string $label, ?string $widget = null, array $options = []): array
    {
        return ['name' => $name, 'label' => $label]
            + ($widget === null ? [] : ['widget' => $widget])
            + ($options === [] ? [] : ['options' => $options]);
    }
}
