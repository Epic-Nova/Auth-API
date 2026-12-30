# Epic Nova — Infrastructure & Ecosystem

> Build a game. Build a studio. Build an ecosystem.

## Vision
A modular foundation for studios, games, community services and independent storefronts. Shared identity, infrastructure and distribution should reduce the need to build the same foundations repeatedly without forcing studios into a single brand or business model.

## Architecture
- Novaverse, the central website and ecosystem entry point.
- Auth API: identity, authentication, authorization, provider-based login, OAuth, roles, permissions, scopes, shards and token lifecycle. No universal downstream data access.
- Profile API and Payment API: independent owners of their respective domains.
- Shared login packages: standardized integration and authorization checks.
- Celestia Nova: host daemon, Docker/runtime orchestration, service discovery, health, lifecycle, termination, primary coordination and public/private status reporting.
- KeyForge: certificates, VPN credentials, application keys, rotation, revocation and hardware-backed credentials. YubiKey private keys should remain hardware-bound; rotate registrations rather than exporting keys.
- RabbitMQ: asynchronous coordination over the protected VPN.
- Database Broker: mediated data access; no direct community database access.
- CDN: access-controlled distribution, including private chat attachments.

## Identity and data
Authenticatable is the common identity foundation. Accounts and profiles represent human identities. A Shard becomes a server profile when it is bound to an Application UUID. It retains its own ShardIdentifier, profile public key and hierarchy. Vault roles and permission collections define allowed operations. Attachable Data defines extensible data types and restrictions. Attached Data and temporary attachments hold values. Authorization must combine resource ownership, tenant boundaries, operation permissions and assurance requirements, including MFA or identity verification. Verification references should avoid retaining identity documents. Encryption alone does not establish anonymity.

## Authentication provider ownership

Authentication providers own the rules, validation, cryptography and workflow
for their credential type. The password provider owns password policy,
hashing, verification and recovery. Auth API owns identity lookup, access
decisions, token lifecycle and authenticated storage of provider state. It
dispatches provider actions through the gateway to the selected provider
host. Provider packages receive the inputs required for their action and
return typed results for Auth to commit against the identified account.

Password and TOTP are hosted provider APIs. Their versioned packages publish
login fields and actions in a provider contract. Deployment validates each
contract against the package ID, release and artifact digest, then supplies the
read-only catalog through AUTH_PROVIDER_CONTRACT_MANIFEST_FILE. Auth seeds
provider definitions and field metadata from that catalog after migration and
uses the same data for Nova ID discovery. Hosted verification is routed by the
gateway, with Celestia Primary selecting an eligible provider host.

A verified provider process receives only the account material for its current
challenge. A standalone Application API credential requires an explicitly
provisioned identity with its own workload binding and access policy. A package
ID and its artifact digest identify the release and cannot authorize access to
another account's attached data.

## Next milestone: server login
The Auth API resolves the registered Shard profile and its Application privileges. The authenticated Celestia authority must confirm the Shard, deployment lifetime, source IP and instance public key from KeyForge. After confirmation, Auth API signs a PS512 JWT, encrypts it to that instance key and returns the ciphertext. Each token has its own identifier and is bound to one deployment lifetime. Workload tokens have a configurable finite expiry ceiling and no refresh credential. Validation checks the registry, current instance state and key. Termination revokes the tokens of the affected instance. The live authority and termination transport are pending. [Implementation notes and schema upgrade](SERVER-LOGIN-TODO.md)

## Community and launcher
Reviewed community contributions may extend hosted services; independently hosted APIs remain external trust boundaries. Versioned capability schemas support dynamic calls and SDK generation. A Flutter launcher renders declarative studio-specific configurations and extensions. Studios can operate branded stores, payment models and publish to the shared store. Third-party platform integrations depend on supported interfaces and licensing. Community roles must not expose private payment, bank or chat data. User consent and narrowly delegated permissions are required where appropriate.

## Gateway deployment tokens

Publish the authenticated operation `authentication.deployment-token` with
`php artisan nova:publish-api-schema` after provisioning the Auth API Server
Application with public route prefix `auth`. Use a private, authenticated
Redis cache connection shared by replicas with an isolated key prefix
per trust domain. All replicas must share the issued-token registry,
access policies and signing configuration.

### Operator example

For a tester targeting the active API Shard `com.epicnova.shard.core`,
grant the account the following permissions before sign-in.

- `com.epicnova.permissions.environments.development`
- `com.epicnova.permissions.deployments.testing`
- `com.epicnova.permissions.shards.com.epicnova.shard.core` for a Portal account

Run `php artisan db:seed --force --no-interaction` after provisioning
the Shard. This defines the target permission for each active API Shard
with a valid Gateway identifier, the environment and deployment
permissions, and any extra role and permission identifiers configured
below. Assignments to Accounts remain an explicit operator action.
Direct instance access additionally requires
`com.epicnova.permissions.deployments.gateway_bypass`.

For additional restrictions, set comma-separated identifiers on the Auth
API and refresh Laravel's cached configuration on each replica.

```dotenv
INFRA_GATEWAY_ENVIRONMENT_DEVELOPMENT_ROLES=com.epicnova.role.tester
INFRA_GATEWAY_DEPLOYMENT_TESTING_PERMISSIONS=com.epicnova.permissions.deployment.approved
INFRA_GATEWAY_VERIFICATIONS_PER_MINUTE=60000
```

All configured roles and permissions must be present in both the issued
grants and the current account grants. The pattern accepts `ENVIRONMENT`
with `PRODUCTION`, `STAGING` or `DEVELOPMENT`, and `DEPLOYMENT` with
`RELEASE`, `BETA`, `ALPHA` or `TESTING`. Both accept `_ROLES` and
`_PERMISSIONS`. These settings grant no permissions by themselves.

The configured confidential Portal client exchanges a Nova ID authorization
code through `POST /api/v1/authentication/exchange` with
`include_portal_access=true`. Use its `portal_access.access_token` for
the following HTTPS request through the gateway. The internal Auth API
path is `/api/v1/authentication/deployment-token`.

```http
POST /api/auth/v1/authentication/deployment-token HTTP/1.1
Authorization: Bearer <parent-access-token>
Content-Type: application/json
Accept: application/json

{"environment":"development","deployment":"testing","shard":"com.epicnova.shard.core","bMinimizeTokenSize":true}
```

Use the returned `access_token` as a bearer. Its lifetime is capped at
300 seconds and the remaining parent lifetime. Portal tokens keep their
Portal audience, scope, profile and client restrictions. Registered
Account access sessions with a refresh credential can also exchange
for a Shard already present in both the signed and current audiences.
Workload, refresh, native operator and already exchanged credentials
cannot be exchanged here.

### Native Celestia administrators

Publish the Auth schema with `php artisan nova:publish-api-schema` after
upgrading. Aegis uses Nova ID device approval with PKCE and a five-minute
operator token. A trusted ingress may request the deployment context of a
native operator. Auth verifies the registered token, live account and
`com.epicnova.roles.network-administrator` membership. Only a successful
check yields `{"allowed":true,"native_operator":true}`. This selects the
network's default Auth or CDN service on the main gateway hostname.
It grants no deployment selection, direct instance access or service identity.

The published `GET /api/auth/v1/network-admin/mesh/snapshot` operation
requires the native administrator role on every call. It exposes instance
IDs, health, lease expiry and election information. Internal endpoints and
capabilities stay private. The service-only election API keeps its original
permission and scope checks.

### Deployment token storage

| Mode | Signed PS512 token | Redis key `gateway:token:<jti>` |
| --- | --- | --- |
| Default or `false` | Environment, Deployment, Shard, Scopes, Roles, Permissions and session claims | Account ID only, for tracking |
| `true` | Session claims and SHA-256 digest of the context | Account ID, JTI and context checked against the signed digest |

Both modes require a successful Redis write with a matching TTL at
issuance. Full tokens require no Redis context read. A missing, altered
or unavailable compact context denies access. A revoked parent, closed
account, withdrawn required grant or disabled target also denies access.
Redis records age out by TTL. The SQL registry determines revocation.

### Gateway integration

Send the bearer and `X-Infra-Authority` only over verified private TLS
to the configured Auth API. The authority credential comes from
`INFRA_WORKLOAD_VERIFIER_TOKEN_FILE`. Keep both internal operations
unpublished. On shared hostnames, send exactly `{}` to
`POST /api/v1/internal/deployment/context`. Only HTTP 200 with
`allowed=true` and the verified `environment`, `deployment` and `shard`
selects a destination from the local route inventory. Direct routes use
`POST /api/v1/internal/deployment/verify` with `instance_id`, `environment`,
`deployment` and the trusted route's `shard` when available. They check
the bypass permission and any existing token binding.

The internal endpoints and `GET /api/v1/discovery/endpoints/resolve`
apply the configured gateway rate separately per endpoint and source IP
after validating the authority. Requests lacking this credential are
limited to 60/minute per endpoint and IP. Configure trusted proxies
explicitly. A successful discovery lookup authorizes forwarding the
matching operation only. Its resource handler must still enforce access.

## Celestia Nova Gateway Extension (proposal)
An optional native C++ gateway role for authorized daemons: reverse proxy, dynamic discovery, health-aware load balancing, TLS/mTLS, WebSockets, connection pooling, rate limiting, timeouts, circuit breakers, metrics, tracing and graceful reloads. Evaluate Envoy as an existing proxy and Boost.Asio/Beast, Drogon, OpenSSL, nghttp2 and QUICHE as potential building blocks; benchmark before selecting, review licenses and avoid implementing cryptography or protocols from scratch. Isolate gateway privileges from host orchestration.

## Additional ideas
Desired-state reconciliation, automatic self-healing, horizontal scaling, rolling deployments, rollback, verified workload identities, per-instance credentials and immediate revocation on termination.

## Security review checklist
- Explicit route/action/HTTP-method allowlists; deny by default, including reflection-based routing.
- Validate JWT signature, issuer, audience, expiry, not-before, token type and registry state; separate refresh and access semantics; authorize revocation ownership and recompute permissions on refresh.
- Short-lived user tokens, instance-bound workload tokens with a finite expiry ceiling, secure random identifiers, optional proof of possession, per-instance keys, rotation and revocation.
- Bind workload registration and heartbeat updates to authorized deployment identity; prevent identity overwrite and stale IP reuse. Trust forwarded addresses only from configured proxies.
- Fail closed on unavailable authorization or stale registry data; rate-limit token issuance.
- Enforce tenant, record and field isolation independently in brokers and resource services; prevent role escalation and excessive delegation.
- Segment VPN access; authenticate and encrypt RabbitMQ connections; restrict queues and Docker access.
- Review contributions, scan dependencies and Unicode controls, isolate builds, sign artifacts, use reproducible builds where feasible; never execute arbitrary launcher configuration.
- Audit sensitive access and administrative operations; protect logs from alteration and secret leakage.
- Isolate payment flows, minimize personal data, enforce retention and consent; use established payment providers where appropriate.
- Test failure modes, authorization negatives, key rotation, replay and cross-tenant access.

## Status
As reported by the project owner, overall progress is approximately 20%, with scaffolding for most applications, a functioning Auth API, Nova Wars website and early Celestia Nova alpha. The inspected Auth API contains token signing and registry logic, OAuth, dynamic capability discovery and mesh heartbeat code. This is not an independently tested production readiness assessment. Target: end of 2027, subject to integration and validation.

## Conclusion (assuming mature, secure operation)
Epic Nova would be a platform for building platforms, not merely another launcher or storefront. By centralizing reusable infrastructure while decentralizing ownership, creativity and domain responsibilities, it would make capabilities traditionally associated with large technology organizations accessible to smaller studios. Studios could retain their identity and business models while participating in an interoperable ecosystem. Its greatest achievement would not be replacing Steam or Epic Games Store, but reducing the cost and complexity of building the companies, communities and services behind games. This conclusion evaluates the intended completed architecture, not the current implementation.
