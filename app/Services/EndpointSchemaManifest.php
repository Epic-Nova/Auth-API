<?php

namespace App\Services;

use Illuminate\Support\Str;

final class EndpointSchemaManifest
{
    /** @return array<string, array<string, mixed>> */
    public static function contracts(): array
    {
        $contracts = self::serviceContracts() + self::oauthGrantContracts() + self::oauthManagementContracts() + self::serverProfileContracts() + self::cdnPolicyContracts() + self::storageCatalogContracts() + self::authorisationContracts() +
            self::attachmentContracts() + self::accountContracts() + self::administrativeContracts() +
            self::administrativeRelationships() + self::credentialContracts();
        ksort($contracts);

        return $contracts;
    }

    private static function oauthGrantContracts(): array
    {
        $base = '/api/v1/oauth/grants';

        return [
            'oauth.grants.catalog' => self::entry('GET', $base.'/catalog', 'List supported consent pairs and eligible clients and resources for this account.', auth: true,
                optionalQuery: ['client_id' => 'string', 'zone' => 'string'],
                returns: ['zones' => 'array', 'zone' => 'string', 'access' => 'array', 'clients' => 'array', 'resources' => 'array']),
            'oauth.grants.request' => self::entry('POST', $base.'/request', 'Prepare a five-minute consent request for explicit resource IDs and matching pairs.', auth: true,
                body: ['client_id' => 'string', 'zone' => 'string', 'scopes' => 'array', 'permissions' => 'array', 'resources' => 'array'],
                returns: ['request_id' => 'string', 'expires_at' => 'string', 'grant' => 'object']),
            'oauth.grants.decision' => self::entry('POST', $base.'/decision', 'Deny a request or approve it once with fresh Nova ID authentication bound to that request.', auth: true,
                body: ['request_id' => 'string', 'decision' => 'string'], returns: ['status' => 'string', 'grant_id' => 'string']),
            'oauth.grants.list' => self::entry('GET', $base.'/list', 'List your unexpired approvals.', auth: true, returns: ['data' => 'array']),
            'oauth.grants.revoke' => self::entry('DELETE', $base.'/{id}', 'Revoke your approval immediately.', auth: true, pathFields: ['id' => 'string'], returns: self::status()),
        ];
    }

    private static function oauthManagementContracts(): array
    {
        $base = '/api/v1/oauth-management/clients';
        $id = ['client' => 'string'];
        $settings = ['name' => 'string', 'scopes' => 'array', 'audiences' => 'array', 'ttl_seconds' => 'integer', 'client_secret' => 'string'];
        $result = ['client' => 'object'];

        return [
            'oauth-management.clients.list' => self::entry('GET', $base, 'List OAuth clients as a platform administrator.', auth: true,
                optionalQuery: ['page' => 'integer', 'per_page' => 'integer', 'search' => 'string'], returns: ['data' => 'array', 'pagination' => 'object']),
            'oauth-management.clients.show' => self::entry('GET', $base.'/{client}', 'Read OAuth client settings.', auth: true, pathFields: $id, returns: $result),
            'oauth-management.clients.create' => self::entry('POST', $base, 'Register an OAuth client with a client secret supplied by the administrator.', auth: true,
                body: $settings, returns: $result),
            'oauth-management.clients.update' => self::entry('PATCH', $base.'/{client}', 'Edit OAuth client settings or replace its secret.', auth: true,
                pathFields: $id, optionalBody: $settings + ['active' => 'boolean'], returns: $result),
            'oauth-management.clients.delete' => self::entry('DELETE', $base.'/{client}', 'Delete an OAuth client and revoke its tokens.', auth: true,
                pathFields: $id, returns: self::status()),
        ];
    }

    private static function serverProfileContracts(): array
    {
        $base = '/api/v1/network-admin/server-profiles';
        $profile = $base.'/{application}';
        $application = ['application' => 'string'];
        $fields = [
            'description' => 'string', 'api' => 'boolean', 'inherit_parent' => 'boolean',
            'vpn_access' => 'string', 'vpn_memberships' => 'array',
            'rabbit_public_inbox' => 'boolean', 'rabbit_private_queue' => 'boolean',
        ];
        $item = ['profile' => 'object'];
        $page = ['page' => 'integer', 'per_page' => 'integer'];
        $list = ['data' => 'array', 'pagination' => 'object'];

        return [
            'network-admin.server-profiles.list' => self::entry('GET', $base, 'List owned Application identities and their server profiles.', auth: true,
                optionalQuery: $page + ['search' => 'string'], returns: $list + ['manage_hosted' => 'boolean']),
            'network-admin.server-profiles.show' => self::entry('GET', $profile, 'Read an owned server profile.', auth: true,
                pathFields: $application, returns: $item),
            'network-admin.server-profiles.create' => self::entry('POST', $base, 'Create a server profile for an owned unbound Application.', auth: true,
                body: ['application_id' => 'string', 'shard_id' => 'string', 'public_key' => 'string', 'active' => 'boolean'],
                optionalBody: $fields, returns: $item),
            'network-admin.server-profiles.create-hosted' => self::entry('POST', $base.'/hosted', 'Create an Application and server profile for a hosted service.', auth: true,
                body: ['service' => 'string', 'shard_id' => 'string', 'public_key' => 'string', 'active' => 'boolean'],
                optionalBody: $fields, returns: $item),
            'network-admin.server-profiles.update' => self::entry('PATCH', $profile, 'Edit settings on an owned server profile.', auth: true,
                pathFields: $application, optionalBody: $fields + ['public_key' => 'string', 'active' => 'boolean'], returns: $item),
            'network-admin.server-profiles.attachments' => self::entry('GET', $profile.'/attachments', 'Read visible values attached to an owned server profile.', auth: true,
                pathFields: $application, optionalQuery: ['page' => 'integer'], returns: $list),
            'network-admin.server-profiles.temporary' => self::entry('GET', $profile.'/temporary-attachments', 'Read visible unexpired temporary values on an owned server profile.', auth: true,
                pathFields: $application, optionalQuery: ['page' => 'integer'], returns: $list),
        ];
    }

    private static function cdnPolicyContracts(): array
    {
        $route = '/api/v1/cdn/read-policies';
        $asset = array_fill_keys(CdnAssetSelection::FIELDS, 'string');

        return [
            'cdn.policies.show' => self::entry('GET', $route, 'Read an existing policy for the exact CDN asset digest.', auth: true,
                query: $asset, returns: ['policy' => 'object']),
            'cdn.policies.update' => self::entry('PUT', $route, 'Update an existing CDN read policy for the exact asset digest.', auth: true,
                body: $asset + ['grant_accounts' => 'array', 'allow_authenticated' => 'boolean', 'confirm' => 'boolean'], returns: self::status('policy')),
            'cdn.policies.revoke' => self::entry('DELETE', $route, 'Revoke the exact selected CDN asset read policy.', auth: true,
                body: $asset + ['confirm' => 'boolean'], returns: self::status()),
        ];
    }

    public static function storageCatalogContracts(): array
    {
        return [
            'storage.status.read' => self::entry('GET', '/api/v1/storage/status', 'Read Storage API readiness as a signed-in Portal Account.', auth: true,
                returns: ['schema_version' => 'integer', 'data' => 'object']),
            'storage.definitions.lookup' => self::entry('GET', '/api/v1/storage/item-definition', 'Read a pinned public game item definition as a signed-in Portal Account.', auth: true,
                query: ['application_id' => 'string', 'item_id' => 'string'], returns: ['schema_version' => 'integer', 'data' => 'object']),
        ];
    }

    private static function serviceContracts(): array
    {
        $pagination = ['page' => 'integer', 'per_page' => 'integer'];
        $shardOptions = [
            'shard_description' => 'string', 'enable_parent_shard_inheritance' => 'boolean', 'is_application_programming_interface' => 'boolean',
        ];

        return [
            'server-login.issue' => self::entry('POST', '/api/v1/server-login', 'Issue a compact encrypted workload credential to a verified server instance.',
                body: ['application_id' => 'string', 'instance_id' => 'string'], contentType: 'application/jose'),
            'server-login.profile' => self::entry('GET', '/api/v1/server-login/profile/{shard}', 'Read the infrastructure profile of the authenticated workload Shard.',
                auth: true, public: true, pathFields: ['shard' => 'string'],
                returns: ['shard_id' => 'string', 'route_prefix' => 'string', 'vpn_access' => 'string', 'vpn_memberships' => 'array',
                    'rabbitmq' => 'object', 'package_registry' => 'string', 'scaling' => 'object', 'bootstrap' => 'object']),
            'shards.list' => self::entry('GET', '/api/v1/shards/list', 'List public Shard profiles in identifier order.', returns: self::status('shards', 'array')),
            'shards.show' => self::entry('GET', '/api/v1/shards/{id}', 'Read the public profile of a Shard by identifier.', pathFields: ['id' => 'string'], returns: self::status('shard')),
            'shards.lookup' => self::entry('GET', '/api/v1/shards/lookup', 'Look up a Shard by identifier.', query: ['shard_identifier' => 'string'], returns: self::status('shard')),
            'shards.create' => self::entry('POST', '/api/v1/shards', 'Register a Shard profile using an administrator session.', auth: true,
                body: ['shard_identifier' => 'string', 'shard_public_key' => 'string', 'is_active' => 'boolean'], optionalBody: $shardOptions, returns: self::status('shard')),
            'shards.update' => self::entry('PATCH', '/api/v1/shards/{id}', 'Update a Shard profile using an administrator session.', auth: true, pathFields: ['id' => 'string'],
                optionalBody: $shardOptions + ['shard_public_key' => 'string', 'is_active' => 'boolean'], returns: self::status('shard')),
            'shards.delete' => self::entry('DELETE', '/api/v1/shards/{id}', 'Delete an unbound Shard profile using an administrator session.', auth: true,
                pathFields: ['id' => 'string'], returns: self::status()),
            'network-admin.applications.list' => self::entry('GET', '/api/v1/network-admin/applications', 'List Applications and bound Shards owned by the verified network administrator Account.',
                auth: true, optionalQuery: $pagination, returns: ['schema_version' => 'integer', 'data' => 'array', 'pagination' => 'object']),
            'network-admin.mesh.snapshot' => self::entry('GET', '/api/v1/network-admin/mesh/snapshot', 'Read node health, lease expiry and election status as a native network administrator.',
                auth: true, returns: ['instances' => 'array', 'policy' => 'object']),
            'authentication.bootstrap' => self::entry('GET', '/api/v1/authentication/bootstrap', 'Read the Nova ID sign-in experience and rendering options.',
                optionalQuery: ['tenant' => 'string'], returns: ['contract_version' => 'string', 'tenant' => 'string', 'sign_in' => 'object',
                    'registration' => 'object', 'rendering' => 'object']),
            'authentication-providers.contracts' => self::entry('GET', '/api/v1/authentication-providers/contracts', 'List the available Nova ID provider contracts.',
                optionalQuery: ['provider' => 'string'], returns: ['contract_version' => 'string', 'schema' => 'object', 'security' => 'object',
                    'error_codes' => 'array', 'providers' => 'array']),
            'authentication.logout' => self::entry('POST', '/api/v1/authentication/logout', 'Revoke the current Account session.', auth: true, returns: self::status()),
            'authentication.validate' => self::entry('POST', '/api/v1/authentication/validate', 'Validate the current session and return its verified claims.', auth: true,
                returns: ['valid' => 'boolean', 'payload' => 'object']),
            'authentication.introspect' => self::entry('POST', '/api/v1/authentication/introspect', 'Read registry details for the current session.', auth: true,
                returns: ['active' => 'boolean', 'payload' => 'object', 'token_state' => 'string', 'token_expiry' => 'string']),
            'authentication.revoke' => self::entry('DELETE', '/api/v1/authentication/revoke', 'Revoke the current session.', auth: true,
                optionalBody: ['jti' => 'string'], returns: self::status()),
        ];
    }

    private static function authorisationContracts(): array
    {
        $base = '/api/v1/authorisation';
        $id = ['id' => 'string'];
        $scopeId = ['scope_identifier' => 'string'];
        $scopeCreate = ['scope_shard' => 'string', 'is_active' => 'boolean'];
        $permissionId = ['permission_identifier' => 'string'];
        $permissionOptions = ['permission_description' => 'string', 'parent_permission' => 'string', 'permission_scope' => 'string'];

        return [
            'authorisation.roles.list' => self::entry('GET', $base.'/list', 'List configured roles.',
                optionalQuery: ['page' => 'integer', 'per_page' => 'integer', 'search' => 'string'],
                returns: self::status('roles', 'array') + ['pagination' => 'object']),
            'authorisation.roles.show' => self::entry('GET', $base.'/{id}', 'Read a role and its relationships.', pathFields: $id, returns: self::status('role')),
            'authorisation.roles.lookup' => self::entry('GET', $base.'/lookup', 'Look up a role by identifier.', query: ['role_identifier' => 'string'], returns: self::status('role')),
            'authorisation.roles.create' => self::entry('POST', $base, 'Create a role.', auth: true, body: ['role_identifier' => 'string'],
                optionalBody: ['parent_role_identifier' => 'string'], returns: self::status('role')),
            'authorisation.roles.update' => self::entry('PATCH', $base.'/{id}', 'Update the parent and direct relationships of a role.', auth: true, pathFields: $id,
                optionalBody: ['parent_role_identifier' => 'string', 'permission_identifiers' => 'array', 'scope_identifiers' => 'array',
                    'shard_identifiers' => 'array', 'permission_collection_identifiers' => 'array'], returns: self::status('role')),
            'authorisation.roles.delete' => self::entry('DELETE', $base.'/{id}', 'Delete a role.', auth: true, pathFields: $id, returns: self::status()),
            'authorisation.scopes.list' => self::entry('GET', $base.'/list-scope', 'List configured scopes.',
                optionalQuery: ['page' => 'integer', 'per_page' => 'integer', 'search' => 'string'],
                returns: self::status('scopes', 'array') + ['pagination' => 'object']),
            'authorisation.scopes.lookup' => self::entry('GET', $base.'/lookup-scope', 'Look up a scope by identifier.', query: $scopeId, returns: self::status('scope')),
            'authorisation.scopes.create' => self::entry('POST', $base.'/create-scope', 'Create a scope for a Shard.', auth: true,
                body: $scopeId + $scopeCreate, optionalBody: ['scope_description' => 'string'], returns: self::status('scope')),
            'authorisation.scopes.update' => self::entry('PATCH', $base.'/update-scope', 'Update a scope.', auth: true, body: $scopeId,
                optionalBody: $scopeCreate + ['scope_description' => 'string'], returns: self::status('scope')),
            'authorisation.scopes.delete' => self::entry('DELETE', $base.'/delete-scope', 'Delete a scope.', auth: true, body: $scopeId, returns: self::status()),
            'authorisation.permissions.list' => self::entry('GET', $base.'/list-permission', 'List configured permissions.',
                optionalQuery: ['page' => 'integer', 'per_page' => 'integer', 'search' => 'string'],
                returns: self::status('permissions', 'array') + ['pagination' => 'object']),
            'authorisation.permissions.lookup' => self::entry('GET', $base.'/lookup-permission', 'Look up a permission by identifier.', query: $permissionId, returns: self::status('permission')),
            'authorisation.permissions.create' => self::entry('POST', $base.'/create-permission', 'Create a permission.', auth: true,
                body: $permissionId + ['is_active' => 'boolean'], optionalBody: $permissionOptions, returns: self::status('permission')),
            'authorisation.permissions.update' => self::entry('PATCH', $base.'/update-permission', 'Update a permission.', auth: true, body: $permissionId,
                optionalBody: $permissionOptions + ['is_active' => 'boolean'], returns: self::status('permission')),
            'authorisation.permissions.delete' => self::entry('DELETE', $base.'/delete-permission', 'Delete a permission.', auth: true, body: $permissionId, returns: self::status()),
        ];
    }

    private static function attachmentContracts(): array
    {
        $base = '/api/v1/attachable-data';
        $type = ['AttachableDataName' => 'string'];
        $identity = ['AttachedOnIdentifier' => 'string', 'AttachedOn' => 'string', 'AttachedDataType' => 'string'];
        $temporaryId = ['TemporarilyAttachedDataIdentifier' => 'string'];
        $definition = ['AttachableForType' => 'array', 'AuthenticationType' => 'string', 'MultiFactorAuthenticationType' => 'string',
            'ValueMatchType' => 'string', 'AttachmentPossibility' => 'array', 'AccessType' => 'string'];
        $definitionOptions = ['AuthenticationAndOrApprovalOn' => 'array', 'AuthenticationProviderIdentifier' => 'string', 'ApprovalEntityIdentifier' => 'string',
            'bIsUnique' => 'boolean', 'bCanHaveMultiple' => 'boolean', 'MaxAllowedCharacters' => 'integer', 'bInvertSafeList' => 'boolean', 'bUseSafeList' => 'boolean',
            'SafeList' => 'string', 'ValueMatch' => 'string'];
        $attachmentFields = ['attachable_data' => 'object', 'attached_data' => 'array', 'temporary_attached_data' => 'array'];

        return [
            'attachable-data.types.list' => self::entry('GET', $base, 'List ordinary attachment definitions visible to the caller.', public: false,
                returns: ['feature' => 'string', 'version' => 'string', 'capabilities' => 'object', 'attachable_data' => 'array']),
            'attachable-data.types.lookup' => self::entry('GET', $base.'/lookup', 'Read one ordinary attachment definition and its visible values.',
                public: false, query: $type, returns: $attachmentFields),
            'attachable-data.types.create' => self::entry('POST', $base.'/create-type', 'Create an ordinary attachment definition.', auth: true,
                body: $type + $definition, optionalBody: $definitionOptions, returns: self::status('attachable_data')),
            'attachable-data.types.update' => self::entry('PATCH', $base.'/update-type', 'Update an ordinary attachment definition.', auth: true,
                body: $type, optionalBody: $definition + $definitionOptions, returns: self::status('attachable_data')),
            'attachable-data.types.delete' => self::entry('DELETE', $base.'/delete-type', 'Delete an ordinary attachment definition.', auth: true, body: $type, returns: self::status()),
            'attachable-data.values.attach' => self::entry('POST', $base.'/attach', 'Attach a value to a validated target.', auth: true,
                body: $identity + ['AttachedData' => 'string'], optionalBody: ['bIsPrimary' => 'boolean'], returns: self::status('attached_data')),
            'attachable-data.values.detach' => self::entry('DELETE', $base.'/detach', 'Remove an attached value from a validated target.', auth: true, body: $identity, returns: self::status()),
            'attachable-data.temporary.list' => self::entry('GET', $base.'/lookup-temporary', 'List visible temporary attachments.', public: false,
                optionalQuery: $identity, returns: ['temporary_attached_data' => 'array']),
            'attachable-data.temporary.attach' => self::entry('POST', $base.'/attach-temporary', 'Stage a temporary attachment.', auth: true,
                body: $identity + ['TemporarilyAttachedData' => 'string'], optionalBody: ['ExpiresAt' => 'string'], returns: self::status('temporary_attached_data')),
            'attachable-data.temporary.update' => self::entry('PATCH', $base.'/update-temporary', 'Update a temporary attachment.', auth: true,
                body: $temporaryId, optionalBody: ['TemporarilyAttachedData' => 'string', 'ExpiresAt' => 'string'], returns: self::status('temporary_attached_data')),
            'attachable-data.temporary.detach' => self::entry('DELETE', $base.'/detach-temporary', 'Remove a temporary attachment.', auth: true,
                body: $temporaryId, returns: self::status()),
        ];
    }

    private static function accountContracts(): array
    {
        $accounts = '/api/v1/accounts';
        $profiles = '/api/v1/profiles';
        $id = ['id' => 'string'];
        $accountId = ['account_identifier' => 'string'];
        $profileId = ['profile_identifier' => 'string'];
        $noteId = ['note_identifier' => 'string'];

        return [
            'accounts.invitations.list' => self::entry('GET', '/api/v1/account-invitations', 'List pending accounts and assignable roles.', auth: true,
                optionalQuery: ['page' => 'integer'], returns: ['invitations' => 'array', 'available_roles' => 'array', 'provider_ready' => 'boolean', 'page' => 'integer', 'pages' => 'integer']),
            'accounts.invitations.issue' => self::entry('POST', '/api/v1/account-invitations', 'Pre-register an email or replace a pending code.', auth: true,
                body: ['email' => 'string', 'roles' => 'array'], optionalBody: ['replace' => 'string'],
                returns: ['id' => 'string', 'code' => 'string', 'expires_at' => 'integer']),
            'accounts.invitations.revoke' => self::entry('DELETE', '/api/v1/account-invitations/{id}', 'Disable this activation code.', auth: true,
                pathFields: ['id' => 'string'], returns: ['revoked' => 'boolean']),
            'accounts.list' => self::entry('GET', $accounts.'/list', 'List Accounts for an administrator.', auth: true,
                optionalQuery: ['page' => 'integer', 'per_page' => 'integer'], returns: ['data' => 'array', 'pagination' => 'object']),
            'accounts.lookup' => self::entry('GET', $accounts.'/lookup', 'Look up an Account for an administrator.', auth: true, query: $accountId, returns: self::status('account')),
            'accounts.show' => self::entry('GET', $accounts.'/{id}', 'Read an Account for an administrator.', auth: true, pathFields: $id, returns: self::status('account')),
            'accounts.update' => self::entry('PATCH', $accounts.'/{id}', 'Update Account closure and retention dates.', auth: true, pathFields: $id,
                optionalBody: ['ClosedAt' => 'string', 'PurgeAfter' => 'string'], returns: self::status('account')),
            'accounts.delete' => self::entry('DELETE', $accounts.'/{id}', 'Delete an Account using an administrator session.', auth: true, pathFields: $id, returns: self::status()),
            'accounts.roles.list' => self::entry('GET', $accounts.'/{id}/roles', 'List assigned and available Account roles.', auth: true, pathFields: $id,
                returns: ['roles' => 'array', 'available_roles' => 'array']),
            'accounts.roles.assign' => self::entry('POST', $accounts.'/{id}/roles', 'Assign a configured role to an active Account.', auth: true, pathFields: $id,
                body: ['role_identifier' => 'string'], returns: ['role_identifier' => 'string']),
            'accounts.notes.list' => self::entry('GET', $accounts.'/list-notes', 'List Account notes for an administrator.', auth: true, query: $accountId, returns: self::status('notes', 'array')),
            'accounts.notes.lookup' => self::entry('GET', $accounts.'/lookup-note', 'Look up an Account note.', auth: true, query: $noteId, returns: self::status('note')),
            'accounts.notes.create' => self::entry('POST', $accounts.'/create-note', 'Create an Account note.', auth: true, body: $accountId + ['note' => 'string'], returns: self::status('note')),
            'accounts.notes.update' => self::entry('PUT', $accounts.'/update-note', 'Update an Account note.', auth: true, body: $noteId + ['note' => 'string'], returns: self::status('note')),
            'accounts.notes.delete' => self::entry('DELETE', $accounts.'/delete-note', 'Delete an Account note.', auth: true, body: $noteId, returns: self::status()),
            'profiles.list' => self::entry('GET', $profiles.'/list', 'List the profiles for an Account.', auth: true, query: $accountId, returns: self::status('profiles', 'array')),
            'profiles.lookup' => self::entry('GET', $profiles.'/lookup', 'Look up a profile.', auth: true, query: $profileId, returns: self::status('profile')),
            'profiles.show' => self::entry('GET', $profiles.'/{id}', 'Read a profile by identifier.', auth: true, pathFields: $id, returns: self::status('profile')),
            'profiles.create' => self::entry('POST', $profiles, 'Create an Account profile.', auth: true,
                body: $accountId + ['profile_name' => 'string', 'profile_hashtag_identifier' => 'string'],
                optionalBody: ['profile_nickname' => 'string'], returns: self::status('profile')),
            'profiles.update' => self::entry('PATCH', $profiles.'/{id}', 'Update a profile.', auth: true, pathFields: $id,
                optionalBody: ['profile_name' => 'string', 'profile_hashtag_identifier' => 'string', 'profile_nickname' => 'string', 'is_public' => 'boolean',
                    'is_searchable' => 'boolean', 'is_verified' => 'boolean', 'is_deletable' => 'boolean'], returns: self::status('profile')),
            'profiles.delete' => self::entry('DELETE', $profiles.'/{id}', 'Delete a profile.', auth: true, pathFields: $id, returns: self::status()),
            'profiles.reservations.lookup' => self::entry('GET', $profiles.'/lookup-reserved', 'Look up a reserved profile identifier.', auth: true,
                query: $profileId, returns: self::status('reserved')),
            'profiles.reservations.create' => self::entry('POST', $profiles.'/reserve', 'Reserve a profile identifier.', auth: true,
                body: $profileId, optionalBody: ['reserved_by' => 'string'], returns: self::status('reserved')),
            'profiles.reservations.delete' => self::entry('DELETE', $profiles.'/unreserve', 'Release a profile identifier reservation.', auth: true,
                body: $profileId, returns: self::status()),
            'profiles.rejections.lookup' => self::entry('GET', $profiles.'/lookup-rejected', 'Look up a rejected profile identifier.', auth: true,
                query: $profileId, returns: self::status('rejected')),
            'profiles.rejections.create' => self::entry('POST', $profiles.'/reject', 'Reject a profile identifier.', auth: true,
                body: $profileId, optionalBody: ['rejection_reason' => 'string'], returns: self::status('rejected')),
            'profiles.rejections.delete' => self::entry('DELETE', $profiles.'/unreject', 'Remove a profile identifier rejection.', auth: true,
                body: $profileId, returns: self::status()),
        ];
    }

    private static function administrativeContracts(): array
    {
        $providers = '/api/v1/authentication-providers';
        $entities = '/api/v1/approval-entities';
        $bans = '/api/v1/bans';
        $id = ['id' => 'string'];
        $banId = ['ban_identifier' => 'string'];
        $options = ['ban_type' => 'string', 'ban_expires' => 'string'];

        return [
            'authentication-providers.list' => self::entry('GET', $providers.'/list', 'List authentication provider definitions for an administrator.', auth: true, returns: self::status('providers', 'array')),
            'authentication-providers.lookup' => self::entry('GET', $providers.'/lookup', 'Look up an authentication provider.', auth: true,
                query: ['provider_identifier' => 'string'], returns: self::status('provider')),
            'authentication-providers.show' => self::entry('GET', $providers.'/{id}', 'Read an authentication provider definition.', auth: true, pathFields: $id, returns: self::status('provider')),
            'authentication-providers.create' => self::entry('POST', $providers, 'Create an authentication provider definition.', auth: true,
                body: ['provider_friendly_identifier' => 'string', 'can_user_login' => 'boolean'], optionalBody: ['provider_description' => 'string'], returns: self::status('provider')),
            'authentication-providers.update' => self::entry('PATCH', $providers.'/{id}', 'Update an authentication provider definition.', auth: true,
                pathFields: $id, optionalBody: ['provider_description' => 'string', 'can_user_login' => 'boolean'], returns: self::status('provider')),
            'authentication-providers.delete' => self::entry('DELETE', $providers.'/{id}', 'Delete an authentication provider definition.', auth: true, pathFields: $id, returns: self::status()),
            'approval-entities.list' => self::entry('GET', $entities.'/list', 'List configured approval entities.', auth: true, returns: self::status('entities', 'array')),
            'approval-entities.lookup' => self::entry('GET', $entities.'/lookup', 'Look up an approval entity.', auth: true, query: ['entity_identifier' => 'string'], returns: self::status('entity')),
            'approval-entities.show' => self::entry('GET', $entities.'/{id}', 'Read an approval entity.', auth: true, pathFields: $id, returns: self::status('entity')),
            'approval-entities.create' => self::entry('POST', $entities, 'Register an approval endpoint.', auth: true, body: ['entity_api_url' => 'string'],
                optionalBody: ['request_type' => 'string'], returns: self::status('entity')),
            'approval-entities.update' => self::entry('PATCH', $entities.'/{id}', 'Update an approval entity.', auth: true,
                pathFields: $id, optionalBody: ['entity_api_url' => 'string', 'request_type' => 'string'], returns: self::status('entity')),
            'approval-entities.delete' => self::entry('DELETE', $entities.'/{id}', 'Delete an approval entity.', auth: true, pathFields: $id, returns: self::status()),
            'bans.list' => self::entry('GET', $bans.'/list', 'List bans for an administrator.', auth: true,
                optionalQuery: ['authenticatable_identifier' => 'string'], returns: self::status('bans', 'array')),
            'bans.lookup' => self::entry('GET', $bans.'/lookup', 'Look up a ban.', auth: true, query: $banId, returns: self::status('ban')),
            'bans.show' => self::entry('GET', $bans.'/{id}', 'Read a ban and related records.', auth: true, pathFields: $id, returns: self::status('ban')),
            'bans.create' => self::entry('POST', $bans, 'Create a ban.', auth: true,
                body: ['authenticatable_identifier' => 'string', 'ban_reason' => 'string'], optionalBody: $options, returns: self::status('ban')),
            'bans.update' => self::entry('PATCH', $bans.'/{id}', 'Update a ban.', auth: true,
                pathFields: $id, optionalBody: ['ban_reason' => 'string', 'ban_status' => 'string'] + $options, returns: self::status('ban')),
            'bans.delete' => self::entry('DELETE', $bans.'/{id}', 'Delete a ban.', auth: true, pathFields: $id, returns: self::status()),
        ];
    }

    private static function administrativeRelationships(): array
    {
        $providers = '/api/v1/authentication-providers';
        $entities = '/api/v1/approval-entities';
        $bans = '/api/v1/bans';
        $identity = ['authenticatable_identifier' => 'string'];
        $entity = $identity + ['entity_identifier' => 'string'];
        $ban = ['ban_identifier' => 'string'];
        $appeal = ['appeal_identifier' => 'string'];
        $evidence = ['evidence_identifier' => 'string'];
        $dataId = ['data_id' => 'string'];
        $attachment = ['attachment_id' => 'string'];

        return [
            'authentication-providers.attachments.list' => self::entry('GET', $providers.'/index-attached', 'List authentication providers attached to an identity.', auth: true,
                query: $identity, returns: self::status('attached_providers', 'array')),
            'authentication-providers.attachments.create' => self::entry('POST', $providers.'/attach', 'Attach a provider to a non-account identity. Account sign-in methods require the verified Nova ID workflow.', auth: true,
                body: $identity + ['provider_identifier' => 'string'], optionalBody: ['is_primary' => 'boolean', 'provider_data' => 'array'], returns: self::status('attached')),
            'authentication-providers.attachments.update' => self::entry('PUT', $providers.'/update-attachment', 'Update a non-account provider attachment.', auth: true,
                body: $attachment, optionalBody: ['is_primary' => 'boolean', 'provider_data' => 'array', 'provider_state' => 'string'], returns: self::status('attached')),
            'authentication-providers.attachments.delete' => self::entry('DELETE', $providers.'/detach', 'Detach a provider from a non-account identity.', auth: true,
                body: $attachment, returns: self::status()),
            'authentication-providers.blacklist.list' => self::entry('GET', $providers.'/index-blacklist', 'List excluded provider scripts for an identity.', auth: true,
                query: $identity, returns: self::status('blacklist', 'array')),
            'authentication-providers.blacklist.create' => self::entry('POST', $providers.'/blacklist', 'Exclude a provider script for an identity.', auth: true,
                body: $identity + ['script_name' => 'string'], returns: self::status('blacklisted')),
            'authentication-providers.blacklist.delete' => self::entry('DELETE', $providers.'/unblacklist', 'Remove a provider script exclusion.', auth: true,
                body: ['blacklist_id' => 'string'], returns: self::status()),
            'approval-entities.data.list' => self::entry('GET', $entities.'/list-data', 'List approval data for an identity and entity.', auth: true,
                query: $entity, returns: self::status('data', 'array')),
            'approval-entities.data.create' => self::entry('POST', $entities.'/create-data', 'Create approval data for an identity and entity.', auth: true,
                body: $entity + ['entity_data' => 'array'], returns: self::status('data')),
            'approval-entities.data.update' => self::entry('PUT', $entities.'/update-data', 'Update approval data.', auth: true,
                body: $dataId + ['entity_data' => 'array'], returns: self::status('data')),
            'approval-entities.data.delete' => self::entry('DELETE', $entities.'/delete-data', 'Delete approval data.', auth: true,
                body: $dataId, returns: self::status()),
            'bans.appeals.list' => self::entry('GET', $bans.'/list-appeal', 'List appeals for a ban.', auth: true, query: $ban, returns: self::status('appeals', 'array')),
            'bans.appeals.lookup' => self::entry('GET', $bans.'/lookup-appeal', 'Look up an appeal.', auth: true, query: $appeal, returns: self::status('appeal')),
            'bans.appeals.create' => self::entry('POST', $bans.'/create-appeal', 'Create a ban appeal.', auth: true,
                body: $ban + ['appeal_reason' => 'string'], returns: self::status('appeal')),
            'bans.appeals.update' => self::entry('PUT', $bans.'/update-appeal', 'Update a ban appeal.', auth: true,
                body: $appeal, optionalBody: ['appeal_reason' => 'string', 'appeal_status' => 'string', 'decision_reason' => 'string'], returns: self::status('appeal')),
            'bans.appeals.delete' => self::entry('DELETE', $bans.'/delete-appeal', 'Delete a ban appeal.', auth: true, body: $appeal, returns: self::status()),
            'bans.evidence.list' => self::entry('GET', $bans.'/list-evidence', 'List evidence for a ban.', auth: true, query: $ban, returns: self::status('evidences', 'array')),
            'bans.evidence.lookup' => self::entry('GET', $bans.'/lookup-evidence', 'Look up a ban evidence record.', auth: true, query: $evidence, returns: self::status('evidence')),
            'bans.evidence.create' => self::entry('POST', $bans.'/create-evidence', 'Record evidence for a ban.', auth: true,
                body: $ban + ['evidence_uri' => 'string'], returns: self::status('evidence')),
            'bans.evidence.update' => self::entry('PUT', $bans.'/update-evidence', 'Update a ban evidence record.', auth: true,
                body: $evidence + ['evidence_uri' => 'string'], returns: self::status('evidence')),
            'bans.evidence.delete' => self::entry('DELETE', $bans.'/delete-evidence', 'Delete a ban evidence record.', auth: true, body: $evidence, returns: self::status()),
        ];
    }

    private static function credentialContracts(): array
    {
        $base = '/api/v1/authentication';
        $identity = ['authenticatable_identifier' => 'string'];
        $tokenPair = [
            'token_type' => 'string', 'expires_in' => 'integer', 'access_token' => 'string', 'refresh_token' => 'string',
            'access_token_jti' => 'string', 'refresh_token_jti' => 'string',
        ];
        $clientCredentials = ['client_id' => 'string', 'client_secret' => 'string'];

        return [
            'native-login.device-authorization' => self::entry('POST', '/api/v1/native-login/device-authorization', 'Start Nova ID sign-in for the public Celestia native client using a SHA-256 verifier challenge.',
                body: ['client_id' => 'string', 'code_challenge' => 'string', 'code_challenge_method' => 'string'],
                returns: ['device_code' => 'string', 'user_code' => 'string', 'verification_uri' => 'string', 'expires_in' => 'integer', 'interval' => 'integer']),
            'native-login.device-token' => self::entry('POST', '/api/v1/native-login/device-token', 'Poll or redeem an approved native sign-in using its original verifier.',
                body: ['client_id' => 'string', 'device_code' => 'string', 'code_verifier' => 'string'],
                optionalBody: ['wait_seconds' => 'integer'],
                returns: ['access_token' => 'string', 'token_type' => 'string', 'expires_in' => 'integer']),
            'authentication.reservations.check' => self::entry('POST', $base.'/reservations/check', 'Check a private Portal reservation.', public: false,
                body: $clientCredentials + ['identifier' => 'string'], returns: ['reserved' => 'boolean']),
            'authentication.reservations.claim' => self::entry('POST', $base.'/reservations/claim', 'Activate a reserved Account through the confidential Portal client.', public: false,
                body: $clientCredentials + ['identifier' => 'string', 'code' => 'string', 'password' => 'string'], returns: ['claimed' => 'boolean']),
            'authentication.challenges.start' => self::entry('POST', $base.'/challenges', 'Discover first-factor providers or start the selected Nova ID challenge.', public: false,
                body: ['identifier' => 'string', 'client_id' => 'string'], optionalBody: ['provider_id' => 'string', 'intent' => 'string', 'oauth_grant_request_id' => 'string'],
                returns: ['status' => 'string', 'providers' => 'array', 'challenge_id' => 'string', 'provider_id' => 'string', 'step' => 'object', 'submission_nonce' => 'string', 'expires_in' => 'integer']),
            'authentication.challenges.submit' => self::entry('POST', $base.'/challenges/{challengeId}/steps/{stepId}', 'Submit the current password or enrolled second factor.', public: false,
                pathFields: ['challengeId' => 'string', 'stepId' => 'string'], body: ['client_id' => 'string', 'submission_nonce' => 'string'], optionalBody: ['provider' => 'object', 'fields' => 'object'],
                returns: ['status' => 'string', 'provider_id' => 'string', 'providers' => 'array', 'step' => 'object', 'submission_nonce' => 'string', 'expires_in' => 'integer',
                    'authorization_code' => 'string', 'code_expires_in' => 'integer']),
            'authentication.exchange' => self::entry('POST', $base.'/exchange', 'Exchange a one-time Nova ID code for the verified identity using confidential OAuth client credentials.',
                public: false, body: $clientCredentials + ['grant_type' => 'string', 'code' => 'string'], optionalBody: ['response_mode' => 'string', 'include_portal_access' => 'boolean', 'oauth_grant_request_id' => 'string'],
                returns: ['response_mode' => 'string', 'identity' => 'object']),
            'authentication.password-recovery.request' => self::entry('POST', $base.'/password/reset/request', 'Request account recovery from a configured confidential OAuth client.', public: false,
                body: ['email' => 'string'], returns: self::status()),
            'authentication.password-recovery.complete' => self::entry('POST', $base.'/password/reset/complete', 'Redeem a one-time recovery link bound to the confidential OAuth client.', public: false,
                body: ['token' => 'string', 'password' => 'string', 'password_confirmation' => 'string'], returns: self::status()),
            'authentication.login' => self::entry('POST', $base.'/login', 'Start an Account session using its attached authentication provider.', public: false,
                body: $identity + ['provider_identifier' => 'string', 'input' => 'string'], optionalBody: ['parameters' => 'array'], returns: $tokenPair),
            'authentication.deployment-token' => self::entry('POST', $base.'/deployment-token', 'Exchange an active Account session for a deployment-bound access token.', auth: true,
                body: ['environment' => 'string', 'deployment' => 'string', 'shard' => 'string'],
                optionalBody: ['bMinimizeTokenSize' => 'boolean', 'network' => 'string'],
                returns: ['token_type' => 'string', 'access_token' => 'string', 'expires_in' => 'integer']),
            'authentication.refresh' => self::entry('POST', $base.'/refresh', 'Rotate the session once using its unexpired Refresh token in the Authorization Bearer header.', auth: true, returns: $tokenPair),
            'authentication.tokens.list' => self::entry('GET', $base.'/lookup-issued-tokens', 'List issued session metadata for the selected identity with session-management permission.', auth: true,
                query: $identity, optionalQuery: ['page' => 'integer', 'per_page' => 'integer'],
                returns: ['issued_tokens' => 'array', 'pagination' => 'object']),
            'authentication.tokens.revoke' => self::entry('DELETE', $base.'/revoke-issued-token', 'Revoke an issued session with session-management permission.', auth: true,
                body: ['jti' => 'string'], returns: self::status()),
            'authentication.tokens.revoke-all' => self::entry('DELETE', $base.'/revoke-all-issued-tokens', 'Revoke sessions of the selected identity with session-management permission.', auth: true,
                body: $identity, returns: self::status()),
            'authentication.audit.updates' => self::entry('GET', $base.'/lookup-update-logs', 'Read identity update logs with session-management permission.', auth: true,
                optionalQuery: $identity, returns: ['update_logs' => 'array', 'accounts_with_sessions' => 'integer']),
            'oauth.token' => self::entry('POST', '/api/v1/oauth/token', 'Issue a bearer for a registered OAuth client using client credentials.', public: false,
                body: ['grant_type' => 'string'] + $clientCredentials, optionalBody: ['scope' => 'string', 'audience' => 'string'],
                returns: ['access_token' => 'string', 'token_type' => 'string', 'expires_in' => 'integer', 'scope' => 'string']),
            'oauth.introspect' => self::entry('POST', '/api/v1/oauth/introspect', 'Check token status using registered OAuth client credentials.', public: false,
                body: ['token' => 'string'] + $clientCredentials, returns: ['active' => 'boolean', 'client_id' => 'string', 'scope' => 'string',
                    'token_type' => 'string', 'exp' => 'integer', 'iat' => 'integer', 'sub' => 'array', 'aud' => 'array']),
        ];
    }

    private static function status(?string $name = null, string $type = 'object'): array
    {
        return ['status' => 'string'] + ($name === null ? [] : [$name => $type]);
    }

    private static function entry(
        string $method, string $path, string $description, bool $auth = false, ?bool $public = null,
        array $pathFields = [], array $query = [], array $optionalQuery = [], array $body = [], array $optionalBody = [],
        array $returns = [], string $contentType = 'application/json',
    ): array {
        return [
            'method' => $method,
            'path' => $path,
            'authentication' => $auth ? 'required' : 'none',
            'public' => $public ?? ! $auth,
            'description' => $description,
            'required' => [...self::fields($pathFields, 'path'), ...self::fields($query, 'query'), ...self::fields($body, 'body')],
            'optional' => [...self::fields($optionalQuery, 'query'), ...self::fields($optionalBody, 'body')],
            'returns' => ['type' => $contentType === 'application/jose' ? 'string' : 'object', 'content_type' => $contentType] +
                ($returns === [] ? [] : ['fields' => self::fields($returns)]),
        ];
    }

    private static function fields(array $fields, ?string $location = null): array
    {
        $descriptions = [
            'id' => 'Resource identifier.',
            'page' => 'One-based page number.',
            'per_page' => 'Maximum results per page.',
            'status' => 'Operation status.',
            'schema_version' => 'Version of the response envelope.',
        ];
        $result = [];
        foreach ($fields as $name => $type) {
            $result[] = ['name' => $name, 'type' => $type, 'description' => $descriptions[$name] ?? Str::headline($name).'.'] +
                ($location === null ? [] : ['location' => $location]);
        }

        return $result;
    }
}
