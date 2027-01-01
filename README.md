<p align="center"><a href="https://laravel.com" target="_blank"><img src="https://raw.githubusercontent.com/laravel/art/master/logo-lockup/5%20SVG/2%20CMYK/1%20Full%20Color/laravel-logolockup-cmyk-red.svg" width="400" alt="Laravel Logo"></a></p>

<p align="center">
<a href="https://github.com/laravel/framework/actions"><img src="https://github.com/laravel/framework/workflows/tests/badge.svg" alt="Build Status"></a>
<a href="https://packagist.org/packages/laravel/framework"><img src="https://img.shields.io/packagist/dt/laravel/framework" alt="Total Downloads"></a>
<a href="https://packagist.org/packages/laravel/framework"><img src="https://img.shields.io/packagist/v/laravel/framework" alt="Latest Stable Version"></a>
<a href="https://packagist.org/packages/laravel/framework"><img src="https://img.shields.io/packagist/l/laravel/framework" alt="License"></a>
</p>

## Initialize Auth on a fresh network

Use the two MariaDB connections in `config/database.php`. Set `DB_CONNECTION=AuthConnection` and provide `AUTH_DB_*` and `RESTRICTIONS_DB_*` for the two schemas and their migration users. For local Sail, copy `.env.example` to `.env` and set a private `DB_PASSWORD` before starting Sail. On a new volume the MariaDB initialization scripts create both schemas for the local user. Existing volumes and externally managed databases need both schemas provisioned in advance.

Set a stable Laravel `APP_KEY` once. For an Auth workload, configure `INFRA_BOOT_AUTH_SHARD_ID`, `INFRA_BOOT_AUTH_IDENTITY_UUID` and `INFRA_BOOT_AUTH_PROFILE_KEY_FILE` with the assigned Shard, dedicated Application UUID and path to its public PEM. Mount the approved provider release manifest at `AUTH_PROVIDER_CONTRACT_MANIFEST_FILE` for hosted Password and TOTP definitions.

```sh
vendor/bin/sail artisan infra:install-auth --with-profile --force --no-interaction
```

The installer migrates `AuthConnection` first and `RestrictionsConnection` second, each with its own migration history. It then runs `db:seed`, which initializes profiles whenever a public key file is configured. The Auth profile starts on the private VPN with a shared RabbitMQ inbox and its own workload audience. The command keeps operator settings and rejects conflicting bindings. Without a configured key, Composer setup seeds definitions only. The `--with-profile` option requires valid Auth profile settings. Rerun the installer for upgrades or run `db:seed` after registering additional API Shards. Plain `migrate` does not traverse the connection directories.

An owner installation also sets `INFRA_STORAGE_CATALOG_SHARD=infra.storage-api`, a distinct lowercase UUID in `INFRA_STORAGE_CATALOG_APPLICATION_UUID` and `INFRA_BOOT_STORAGE_PROFILE_KEY_FILE` pointing to a dedicated RSA public PEM of at least 2048 bits. Keep its private key outside Auth. The default seed registers the Storage API profile on the private network without starting Storage, publishing its dashboard or granting workload roles. The initial owner sees the configured profiles after activation. To repair missing profiles or owner links on an existing installation, run `php artisan infra:seed-auth --reconcile-owner --no-interaction` after migrations. It leaves pending reservations unassigned and rejects conflicting keys, identities, Shards or owners.

For private status checks, mount `INFRA_SYNTHETIC_PROBE_CLIENT_ID_FILE` with a dedicated lowercase UUID v4 and `INFRA_SYNTHETIC_PROBE_TOKEN_FILE` with 64 random lowercase hex characters. Restrict both to Auth and the local status reporter. Activation or owner reconciliation registers the OAuth client **Epic Nova Auth API status reporter** under the first activated installation owner. No user or workload roles are copied. The owner can inspect this registration and revoke it with `PATCH /api/v1/oauth-management/clients/{client}` and `{"active":false}`. Repeated installation keeps revoked clients disabled.

The local reporter authenticates with HTTP Basic on `POST /api/v1/internal/probes/token` using `grant_type=client_credentials`, `scope=nova.probes.read` and `audience=nova.probes`. Only the private probe routes accept its 60-second opaque bearer token. `GET /api/v1/internal/probes/auth-api/{check}` accepts `runtime`, `profiles`, `discovery`, `auth-database`, `restrictions-database`, `application-database`, `redis`, `signing` or `password-provider` with no query or body. Success returns HTTP 204. A failed check returns HTTP 503. The password provider check reads the published provider contract and enabled provider registration without attempting a login. Keep credentials and results out of logs. Token validation requires the shared Auth cache.

Composer setup uses `--generate-missing-key` to initialize an empty local `APP_KEY` and keeps an existing key. The reserved Account definition `auth.credential.vpn-profile-v1` requires authentication and MFA, excludes generic readers, and allows multiple encrypted envelopes of up to 65,536 characters. A conflicting definition stops seeding. Provisioning devices and exporting VPN profiles remain separate operations.

The seed creates no Accounts, OAuth secrets or user grants. Provision the Portal client separately using `infra:seed-portal-nova-id-client` with its mounted ID and secret files. Before issuing [Gateway deployment tokens](docs/ECOSYSTEM.md#gateway-deployment-tokens), provide the external PS512 signing key (`INFRA_AUTH_JWK_FILE`), shared verifier credential (`INFRA_WORKLOAD_VERIFIER_TOKEN_FILE`) and private Redis cache. Both full and minimized tokens use Redis.

## First network owner

On a fresh Auth database run the existing installer and Portal client seed. Celestia then invokes `php artisan infra:reserve-owner --network=infra.auth-api --account=<owner-uuid-v4>` privately on the primary, sending the operator-confirmed email on stdin. The shard must match `INFRA_BOOT_AUTH_SHARD_ID`. Use a separate owner UUID from the Auth application UUID. Never record the command output in installation logs.

The command returns one ten-digit string, including any leading zeroes. The code expires after 30 minutes or five incorrect submissions. Only a keyed digest is persisted. Repeating the command with the same unclaimed identity rotates the code. A different identity, an existing Account or a consumed reservation blocks this bootstrap operation.

The VPN Portal backend submits JSON with `client_id`, `client_secret` and `identifier` to `POST /api/v1/authentication/reservations/check`. A `reserved` result enables the registration form. Submit the same fields plus `code` and `password` (12–72 characters, at most 72 bytes) to `POST /api/v1/authentication/reservations/claim`. Keep both operations on the private backend since they identify pending reservations. The browser never receives the OAuth client secret.

Successful redemption trusts the operator-confirmed email, uses the hosted password provider’s `credential.prepare` action, creates a Europe-region Account and assigns only `com.epicnova.roles.network-administrator`. The client must then complete normal Nova ID login. Role storage uses the separate Restrictions connection. Its idempotent grant precedes the final Auth commit, so retry an interrupted claim with the same identity. A failed Auth commit can leave a role reference without an active Account.

## Server login

Server workloads use a registered application identity and receive an encrypted token for one Celestia deployment lifetime. The [server-login implementation notes](docs/SERVER-LOGIN-TODO.md) cover the existing database upgrade and the Celestia integration. The [ecosystem overview](docs/ECOSYSTEM.md#next-milestone-server-login) describes where it fits.

## Nova ID password sign-in

The Auth API serves the bootstrap and provider contracts. It sends password and enrolled TOTP verification requests to the native Gateway using `AUTH_PROVIDER_GATEWAY_ORIGIN` and a dedicated `AUTH_PROVIDER_GATEWAY_TOKEN_FILE`. The Gateway routes each request to the registered provider. The configured origin uses HTTPS. For the private local Compose network, `AUTH_PROVIDER_GATEWAY_ALLOW_INTERNAL_HTTP=true` permits `http://gateway-runtime:8090`. A temporarily unavailable provider leaves the current challenge nonce available for retry. The challenge is bound to an active OAuth client. That client authenticates when it exchanges its one-time code for the verified Account identity. The portal exchanges the code on its backend and stores its own web session. Enrolled TOTP credentials trigger a second challenge step.

The same flow is available directly through the Gateway.

1. Send `identifier` and `client_id` to `POST /api/auth/v1/authentication/challenges`. The `select_provider` response lists first-factor providers, fields and actions. The list is independent of the identifier's existence or enrollments.
2. Send the same request with a selected `provider_id` to start the challenge. Submit to `POST /api/auth/v1/authentication/challenges/{challengeId}/steps/{stepId}` with `client_id`, the latest `submission_nonce`, and a `provider` object containing `id` and `fields`. Clients can also send `fields` directly with the existing step contract.
3. When a second factor is required, `pending` lists the eligible provider and returns its fields and a fresh nonce. The same opaque challenge ID tracks the attempt for 15 minutes from its start. Auth encrypts pending second-factor and profile-selection state in `TemporarilyAttachedData` and removes it at completion or expiry.
4. After all required factors pass, Auth returns a `profile-selection` step if the Account has any active profiles. Submit the selected `profile_id` with the latest nonce. The options contain only eligible profile IDs and display names. A rejected choice can return a fresh nonce and an updated list. Accounts with zero eligible profiles continue with an Account-only identity.
5. `complete` returns a short-lived `authorization_code`. Redeem it once at `POST /api/auth/v1/authentication/exchange` using the same confidential client's HTTP Basic credentials and `grant_type=authorization_code`. Auth checks the Account, enrolled credentials, and selected profile again during exchange. The verified identity includes the selected `profile_id` and `display_name`.

The database specifies whether a provider can be used as a first or second factor and which channel it uses. A second factor must use a different channel. The current hosted login supports Password followed by an enrolled TOTP factor.

The configured Nova ID Portal client can include `include_portal_access: true` in its backend exchange to obtain `portal_access.access_token`. That Account token has the `com.epicnova.portal` audience, a lifetime of at most 300 seconds, and no refresh credential. When a profile was selected, the token also carries `CurrentProfile`. CDN profile-space requests go through the CDN's separate access rules. Other clients receive `response_mode: identity_only` and the verified identity. Additional Account-token recipients require a separate user-token grant that records the approved client, allowed audiences and scopes, and the user’s authorization for those permissions.

Password sign-in requires an active Account, a verified Auth-owned Account email attachment and a verified attachment of the `com.epicnova.authentication_provider.password` provider. The attachment stores a Laravel password hash under `ProviderData.password_hash`. Provision existing credentials through a trusted operator workflow. The `auth.identity.email` attachment stores the canonical email data. `EmailIdentities` indexes normalized addresses for lookup. Existing entries retain their verification state.

## Password recovery

Enable recovery with `AUTH_PASSWORD_RECOVERY_ENABLED=true` and provide `AUTH_PASSWORD_RESET_CALLBACKS_FILE` with an exact Nova UI callback URL for each trusted OAuth client UUID. The Nova UI backend uses its OAuth client credentials with HTTP Basic authentication. Auth queues recovery on `auth-mail` and sends via the configured SMTP mailer.

A recovery link expires after 15 minutes and can be redeemed once. The URL fragment carries the opaque token to the UI, and Auth stores only its digest. The reset revokes active Auth Access tokens and pending Nova ID login codes tied to the old credential.

`infra:seed-dev-nova-id` requires `APP_ENV=local` or `APP_ENV=development` together with `INFRA_DEV_SANDBOX=development`. Recovery mail in that sandbox goes to its private Mailpit service.

## Endpoint discovery and Application owners

The AuthConnection migrations seed the public endpoint catalog as typed API-owned AttachableData. Use `GET /api/auth/v1/discovery/endpoints?page=1&per_page=20` on the public Gateway to list it and `GET /api/auth/v1/discovery/endpoints/{operation}` for one contract. Each contract lists the method, path, bearer requirement, parameters and response shape.

After the Auth API Application and its Shard are initialized, run `vendor/bin/sail artisan nova:publish-api-schema --no-interaction`. Publication stores indexed contracts and updates the configured Server Application's reserved schema attachment in one transaction. Running it again refreshes that publication. The Gateway resolves the registered method and route through Auth API before dispatching each published request. The catalog list remains paginated. The public catalog serves the anonymous projection. Include a valid Auth API bearer for the protected external contracts. Each target endpoint independently checks its required authorization. The registered Auth Shard is initialized with the `auth` route prefix. Its public paths use `/api/auth/v1/...`, and internal workload routes use `/api/v1/...`. The discovery list reports the supported operation-binding version.

`GET /api/auth/v1/network-admin/applications` returns the authenticated Account's Applications and their bound Shards. Forward the Account's active Auth API user-session bearer. The Account needs a current direct `com.epicnova.roles.network-administrator` role and the matching role in its session. Both pagination values accept 1 through 100.

An operator can assign an existing Application to an eligible Account with `vendor/bin/sail artisan nova:bind-application-owner <application-uuid> <account-uuid> --no-interaction`. Repeating the assignment for the same Account is safe. A transfer to a different Account requires a separate ownership operation.

## Route authorization

Apply `auth.bearer` before `required.role:<id>`, `required.permission:<id>`, or `required.scope:<id>` on a route or route group. Bearer authentication verifies the token and exposes its claims to the requirement middleware. Multiple requirement middleware entries on the same route must all pass. These checks read token claims. Endpoint-specific policies can also verify current role membership, resource ownership, or infrastructure policy.

### TODO for declarative endpoint policies

- Evaluate PHP method attributes or a typed route helper that delegates to the existing role, permission and scope middleware. Define how to combine requirements and how to declare a target audience when the endpoint requires one.
- Provide a reusable policy hook for rules that need request or resource context, such as current ownership and server profile access. Preserve the existing checks while migrating endpoints.
- Test token rejection, missing claims, and resource-level denial, as well as authorized requests. Preserve the distinction between authentication errors and authorization errors.

## CDN read policies

The native CDN serves public publications from its pinned index. For a Protected or Private publication, it sends the exact `reference`, `version`, `environment`, `deployment` and `sha256` to `POST /api/v1/internal/cdn/verify` with the `cdn.content.read` capability. Mount the same dedicated 43-character base64url credential in Auth as `INFRA_CDN_VERIFIER_TOKEN_FILE` and in Celestia as `CELESTIA_CDN_AUTHORITY_TOKEN_FILE`. Configure the verifier URL with `CELESTIA_CDN_AUTHORITY_URL`.

The caller needs an active Auth Account access token with the `com.epicnova.cdn` audience and `cdn.content.read` scope. Auth checks the current owner for Account, Profile and Application namespaces. An operator can grant access to specific Accounts with `grant_accounts`. Setting `allow_authenticated` to `true` grants any Account with the CDN scope and audience access to that exact Protected asset. Private assets accept the owner and explicit grants.

Save or replace one policy with `php artisan nova:set-cdn-read-policy /run/private/cdn-policy.json`. Add `--revoke` to remove the policy for that tuple. The file contains the five exact selection fields and optional `grant_accounts` and `allow_authenticated` fields. Use the canonical reference and digest from the CDN publication index. For example

```json
{
  "reference": "cdn:Protected/guide.json",
  "version": "1.0.0",
  "environment": "production",
  "deployment": "release",
  "sha256": "8cc6d076e8875161a785bc01b71459dd7e93ee5181179f33d945cf18201f3373",
  "allow_authenticated": true
}
```

## About Laravel

Laravel is a web application framework with expressive, elegant syntax. We believe development must be an enjoyable and creative experience to be truly fulfilling. Laravel takes the pain out of development by easing common tasks used in many web projects, such as:

- [Simple, fast routing engine](https://laravel.com/docs/routing).
- [Powerful dependency injection container](https://laravel.com/docs/container).
- Multiple back-ends for [session](https://laravel.com/docs/session) and [cache](https://laravel.com/docs/cache) storage.
- Expressive, intuitive [database ORM](https://laravel.com/docs/eloquent).
- Database agnostic [schema migrations](https://laravel.com/docs/migrations).
- [Robust background job processing](https://laravel.com/docs/queues).
- [Real-time event broadcasting](https://laravel.com/docs/broadcasting).

Laravel is accessible, powerful, and provides tools required for large, robust applications.

## Learning Laravel

Laravel has the most extensive and thorough [documentation](https://laravel.com/docs) and video tutorial library of all modern web application frameworks, making it a breeze to get started with the framework.

In addition, [Laracasts](https://laracasts.com) contains thousands of video tutorials on a range of topics including Laravel, modern PHP, unit testing, and JavaScript. Boost your skills by digging into our comprehensive video library.

You can also watch bite-sized lessons with real-world projects on [Laravel Learn](https://laravel.com/learn), where you will be guided through building a Laravel application from scratch while learning PHP fundamentals.

## Agentic Development

Laravel's predictable structure and conventions make it ideal for AI coding agents like Claude Code, Cursor, and GitHub Copilot. Install [Laravel Boost](https://laravel.com/docs/ai) to supercharge your AI workflow:

```bash
composer require laravel/boost --dev

php artisan boost:install
```

Boost provides your agent 15+ tools and skills that help agents build Laravel applications while following best practices.

## Contributing

Thank you for considering contributing to the Laravel framework! The contribution guide can be found in the [Laravel documentation](https://laravel.com/docs/contributions).

## Code of Conduct

In order to ensure that the Laravel community is welcoming to all, please review and abide by the [Code of Conduct](https://laravel.com/docs/contributions#code-of-conduct).

## Security Vulnerabilities

If you discover a security vulnerability within Laravel, please send an e-mail to Taylor Otwell via [taylor@laravel.com](mailto:taylor@laravel.com). All security vulnerabilities will be promptly addressed.

## License

The Laravel framework is open-sourced software licensed under the [MIT license](https://opensource.org/licenses/MIT).
