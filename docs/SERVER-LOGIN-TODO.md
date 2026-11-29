# Server Login — Implementation TODO

Review baseline: Epic-Nova/Auth-API, feature/server-login; legacy Auth-API-Internal. Read actual migrations, models, controllers, tests and configuration before editing. Do not duplicate existing functionality. Do not merge or deploy untested authentication changes.

## Verified findings
- Authenticatable supports Account and Application. Roles and permissions attach to it, and roles grant scopes. The 2022 and 2026 RestrictionsConnection migrations already define Shards with a public key, parent inheritance, an API flag and an active flag.
- Legacy database/migrations/old/2022_08_03_162123_create_server_clients_table.php defines ServerClients with ServerClientIdentifier and ServerIdentifier; the 2022_08_09 migration adds AssignedShard and mentions TrustedApplications. Neither contains a public key. Legacy ServerLoginController is a TODO stub.
- OAuthClients stores ApplicationIdentity, secret hash, allowed scopes/audiences and TTL; OAuthController uses client credentials and generateTokenPair, not the proposed encrypted server login.
- AttachableForType exists but excludes Server; AttachedData and TemporarilyAttachedData also exclude Server. AttachableDataController attach/attachTemporary validate enum values but do not visibly enforce the definition's AttachableForType or target existence. Store/update request rules require corresponding changes.
- IssuedTokens requires a unique non-null refresh JTI and non-null expiry; LoginTokenTrait always generates a pair. BearerTokenService checks registry state and expiry, but full claim/type/audience enforcement needs review.
- CelestiaInstanceController has heartbeat registry; config/celestia.php describes it as static bootstrap. No verified application-specific authoritative IP lookup or termination-to-revocation contract yet.

## RestrictionsConnection comparison

The legacy master has 25 migrations. The current master consolidates them into 19. Role, shard, scope and permission parent relationships, permission collections and their pivots, bans, appeals, evidence and parameter-role mappings are already represented in the active schema. Cross-database identity references use UUID values.

The legacy Shards migrations define the public profile key and parent inheritance. The current Shards migration preserves those fields and has a self-referencing foreign key. The legacy access check intended active API shards and opt-in child access. The server workload resolver now applies those flags and follows the parent chain. Current Shard, Role, Scope and Permission handlers use the identifiers and relationships defined by the active migrations.

Legacy PermissionType classified entries as Head, Read, Write, Delete or Execute. The checked legacy access path does not enforce those values. The ban schema has a separate migration concern because BannedIn uses a UUID column while ShardIdentifier is a string. A future ban and permission-type contract should define those semantics and how existing data is migrated.

## Implementation checklist
- [ ] Read all relevant active and deprecated migrations, especially create_authenticatable, create_attachable_data, create_attached_data, create_temporarily_attached_data, create_issued_tokens, OAuth client migrations and role/scope references. Inspect migration ordering and actual deployed schema.
- [x] Use Shards as the server profile. Bind a profile to an existing Application UUID via ServerAuthenticatableIdentifier. Ordinary Shards can remain unbound.
- [x] Extend existing migrations and document the upgrade/backfill procedure. Fresh AuthConnection migrations and rollback passed on disposable MariaDB.
- [ ] Add Server to AttachableForType, AttachedOn enums, temporary attachments, relevant creation context, models/morph mappings, requests, factories and seeders. Enforce target existence and actual entity type on all reads/writes/temporary promotion, not merely client-supplied discriminator. Accounts must not attach or read server-only data without explicit authorization.
- [x] Add dedicated ServerLoginController, no new login trait unless necessary; reuse existing signing primitives. Register explicit POST capability and enforce action/method allowlist.
- [x] Resolve server identity and effective roles, scopes, permissions and audiences from the databases. Include active API child Shards that opt into parent inheritance. Reject disabled and unregistered profiles, invalid Application identities, and caller-supplied key or privilege overrides.
- [ ] Obtain fresh authoritative application+instance IP mapping from Celestia Nova via authenticated gateway (RabbitMQ/primary coordination behind it). Confirm real endpoint and response contract from Celestia repository; do not invent production endpoint. Fail closed; trusted proxy handling; bind instance identity to authorized deployment.
- [x] Issue a PS512-signed JWT encrypted to the deployment's attested KeyForge RSA public key with JWE RSA-OAEP-256/A256GCM. Return ciphertext only, with no refresh credential.
- [x] Assign each issue a unique JTI and bind it to one workload lifetime. The existing IssuedTokens migration stores the token type, the instance ID and the nullable refresh JTI. The workload TTL uses a configurable finite ceiling.
- [ ] Authenticated Celestia termination event revokes all tokens of the specific instance, not all instances of the application. Handle crashes, lost events, stale heartbeats, retries, replay, reconciliation and issuance/termination races. Ensure downstream validation observes revocation; offline JWT verification alone is insufficient.
- [ ] Prevent workload tokens entering refresh flow; validate issuer, audience, signature, token type, registry state, time claims as applicable. Secure random JTI; rate limiting; audit logs without secrets.
- [ ] Tests: valid encrypted login and decrypt/signature roundtrip; wrong IP, stale registry, unavailable gateway, invalid key, account identity, cross-instance access, server-only attachments, no refresh token, revocation isolation, crash reconciliation, route/method bypass, existing user/OAuth regression. Run migrations on disposable DB, Pint and test suite.
- [x] Update docs/ECOSYSTEM.md and README references: instance-bound long-lived tokens replace earlier short-lived-only proposal; keep native C++ Gateway Extension, desired state, self-healing, security roadmap and hypothetical conclusion.
- [ ] Report exact changes, tests and remaining external integration blockers. No claim of production readiness without verification.

## Auth API implementation

An administrator registers the Shard and its profile public key through Shard CRUD. A trusted operator binds it to an existing Application with `vendor/bin/sail artisan nova:bind-server-shard <shard-identifier> <application-uuid> --no-interaction`. Repeating the same binding is idempotent. Disabling the Shard suspends workload access and preserves the binding for revocation and attachment references.

POST /api/v1/server-login accepts application_id (the ShardIdentifier) and instance_id. The ShardIdentifier is case-sensitive for login and accepts up to 255 ASCII letters, digits, dots, underscores, colons or hyphens. The instance identifier uses lowercase letters and the same punctuation, up to 128 characters. Both start with an ASCII letter or digit. Auth API checks the direct peer IP and ignores forwarded IP headers for this route. A successful response has media type application/jose and contains the compact encrypted token. AUTH_JWT_WORKLOAD_TTL defaults to 2,592,000 seconds (30 days), with a maximum of 31,536,000 seconds (365 days).

The login route returns 503 until an implementation of ServerInstanceAuthority is registered. Celestia must attest a fresh Shard, source-IP and deployment-lifetime binding through a bounded authenticated call. KeyForge provides the authorized deployment with its own private-key operation. Auth API receives that deployment's public key and key identifier from the authority. ShardPublicKey remains profile metadata. Deployment identifiers and keys are unique per lifetime. Where workloads share a peer IP, the authority must verify the exact deployment through authenticated transport or refuse login. The existing mesh heartbeat accepts a reusable node name.

The live integration must bind an authenticated termination event to the same lifetime, mark it inactive before calling revokeTerminatedInstance, and reconcile missed events and stale registrations. This inactive decision also covers deployments that terminate before issuing their first token. Use a managed Auth API signing key before enabling production. Online validation confirms the exact Shard, lifetime and recipient key identifier, so rotating an instance key invalidates its old tokens. Workload consumers supply their own expected audience to BearerTokenService, which checks current privileges and the online authority on every acceptance.

## InfrastructureBoot integration

The integration uses a local KeyForge authority bridge. Set `INFRA_KEYFORGE_AUTHORITY_URL` and `INFRA_KEYFORGE_AUTHORITY_TOKEN_FILE` to enable it. Remote authority URLs require HTTPS. The explicit internal HTTP setting is scoped to the private Compose endpoint `http://keyforge:8070`. The Auth API sends the requested shard, deployment instance and observed source address to the authorize operation. The active operation rechecks the shard, instance and key identifier during token validation.

Use external signing configuration (`INFRA_AUTH_JWK_FILE` or the deployment's `JWT_*` values). The previous checked-in signing key must be treated as exposed wherever it was used. Rotate it before enabling the service on an existing deployment. The InfrastructureBoot profile key, signer and instance recipient keys are distinct.

`infra:seed-auth` initializes the configured Auth API shard and Application identity plus one dedicated role granting its own audience only. It uses the configured public profile PEM and refuses conflicting identities or shard state. The `Shards` migration also stores optional `InfrastructureVpnMemberships`, `InfrastructureRegistryLocator`, `InfrastructureScaling` and `InfrastructureBootstrap` metadata. These are operator-managed and hidden from generic Shard routes. The fields themselves confer no workload permission or runtime authority.

A verified workload can read its configuration with `GET /api/v1/server-login/profile/{shard}` and its decrypted bearer token. Both the token audience and the workload's own registered shard must match the path. The response includes `shard_id`, `vpn_access`, `vpn_memberships` (identifier array), `rabbitmq`, `package_registry` (HTTPS locator or the private local package endpoint), `scaling` and `bootstrap`. Policy fields are returned by allowlisted name and type. Unset values remain empty or null, and the response is marked `no-store`.

`vpn_access` declares `public`, `private` or `both`. The Auth API initializes as `private`, with public API requests entering through the Gateway. Other Shards without a declared network keep the setting unset. VPN enrollment and the peer allowlist remain part of the deployed WireGuard topology.

The RabbitMQ profile uses the shared internal `celestia.public` exchange with the exact recipient key `celestia.public.<shard>`. The separate `celestia.private` exchange and `celestia.private.<shard>` queue are opt-in. Disabled routes have null values. The Auth API enables its shared inbox by default and keeps the private queue off. The broker provisions actual bindings and credentials separately. The profile carries address metadata only.

An operator can update these settings on an active Application-bound Shard with `nova:bind-server-shard <shard> <application-uuid> --vpn-access=private --rabbit-public-inbox=on --rabbit-private-queue=off --no-interaction`. Omit a setting to keep its existing value. Schedule VPN and RabbitMQ changes alongside the corresponding deployment and ACL updates.

### Hosted authentication providers

Primary placement approves a provider ID, package release and SHA-256 digest for a registered provider host. The host announces itself with a dedicated Mesh writer OAuth client, and Primary reads host registrations through a separate Mesh reader client. Auth API remains the parent invoker of provider requests passed through the Gateway. `ProviderCreator` identifies the publisher of a provider definition.

Before a hosted package can receive its own workload token, the deployment authority needs a verified association from that exact provider release and digest to an active Application-bound Shard and a specific running instance. KeyForge must attest that instance’s recipient key for server login. The current host lease and package approval establish placement but do not establish that per-package identity.

## Upgrade an existing Auth database

1. Confirm the deployed migration ledger and capture Shards from RestrictionsConnection and Authenticatable, AttachableData, AttachedData, TemporarilyAttachedData and IssuedTokens from AuthConnection. Take a recoverable backup and rehearse on a disposable copy. Generate target definitions using both checked-in migration groups against empty databases on the same MariaDB version.
2. Add the nullable UUID ServerAuthenticatableIdentifier and unique index to Shards. The Application reference is checked by the API across connections. Preserve existing attachment enum and set ordering and append Server and OnServerCreation. Make IssuedRefreshTokenJTI nullable while preserving its unique index, then add TokenType with default Access, nullable WorkloadInstanceIdentifier and the composite workload index. Existing token rows retain their refresh JTI and expiry.
3. Bind Shards only to verified existing Application UUIDs. Preserve disabled profiles and existing keys. If the earlier development-only Servers prototype was used, reconcile each verified Application UUID to its selected Shard so existing server attachment UUIDs stay valid. KeyForge supplies fresh per-deployment credentials. Review orphaned or mismatched attachment data and coordinate any data removal separately.
4. Verify foreign keys, indexes, current token issuance and refresh, server attachment restrictions and workload issuance on the copy. Apply the reviewed delta and backfill during an approved deployment. The existing migration files are the fresh-install baseline. A deployed database with those migrations in its ledger needs the schema delta before use.
