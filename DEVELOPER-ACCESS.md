# Developer access

Run AuthConnection migrations first. After provisioning the API shard, run
**php artisan auth:permissions --sync** and **php artisan nova:publish-api-schema**.
Use **php artisan auth:permissions --json** for the current route map. Discovery
is read-only. Sync preserves existing definitions and does not attach roles.
Scope seeding requires a registered Auth server. DatabaseSeeder uses the same
seeders. Keep the migration when rolling back application code.

Developer and trusted-developer sessions can create and rotate their own clients.
Use audience nova.apps and scope com.epicnova.apps.read for the initial self-service
profile. The resource server must enforce audience and scopes. Configure additional
pairs per role in config/developer.php only after review. Workload and portal
clients stay under platform administration. Owner eligibility is checked again
when issuing a token. Already issued tokens follow their revocation/expiry policy.

## Field controls

Add a PHP FieldAccess attribute on a method or parameter to describe an input or a
nested response field. Derived suggestions use query/path reads, body writes and
return fields. Review the catalogue before enabling a field policy. Permissions
are an additional restriction on authenticated bearer routes. They never bypass
a role, scope, session, MFA or object ownership check. An operation with rules
requires the intersection of live role, token permissions, network, environment,
deployment and route resource. Other operations retain their existing policy.
Provide fixed NOVA_NETWORK, NOVA_ENVIRONMENT, NOVA_DEPLOYMENT for a single
installation when the verified portal session omits these dimensions.

Example for field_policies with one developer client. Replace the ID and assign
the listed identifiers separately. A collection rule uses resource "collection"
and no parameter. Use collection rules only for already scoped lists.

~~~php
'com.epicnova.auth.oauth-management.clients.update' => [[
    'role' => DeveloperAccess::DEVELOPER,
    'Network' => 'example', 'Environment' => 'staging', 'Deployment' => 'beta',
    'parameter' => 'client', 'resource' => '<client-uuid>',
    'permissions' => [
        'com.epicnova.auth.oauth-management.clients.update_X',
        'com.epicnova.auth.oauth-management.clients.update.client_R',
        'com.epicnova.auth.oauth-management.clients.update.name_W',
        'com.epicnova.auth.oauth-management.clients.update.client.name_R',
    ],
]],
~~~

This permits a rename and returns the name. Changing a secret requires WX.
A read filter needs R on each ancestor. Unlisted inputs are denied before
the controller runs. A protected field can require R, W, X, RW, RX, WX or RWX.
Session inspection and the security log require Auth.Session.Manage. Counts refer
to distinct account identities with an unexpired active access token. Audit
records exclude before/after values and show the latest 100 changes.

## Pre-registering a Nova ID

The initial, already claimed network owner can check the published menus with
`php artisan infra:owner-menus --account=<uuid>`. Only the explicit
`--grant-platform-admin` switch grants platform administration to that owner.
Renew the session after a role change. This reaches beyond network management.

Platform administrators use **Auth API → Invitations** to reserve one email
with up to sixteen eligible roles. The dashboard lists existing role identifiers
under `com.epicnova.roles.*` except the platform administrator role. No roles are
active before the recipient enters the ten digits and sets a password through
the portal's Nova ID sign-in or the NovaVerse activation form at
`https://epicnova.net/login#activate`. Only the configured confidential website
client (`NOVAVERSE_REGISTRATION_CLIENT_ID`) may submit the internal claim.
The website receives no dashboard session or initial owner grant. Deliver the code separately over a private channel.
Revocation leaves the address reserved. Replacement invalidates the old code.

The owner image installs the reviewed Registration Code Provider in
`/opt/celestia/registration-provider.php`. Its Git revision is
`79c5a9afa2c2fb4c6747f4ce57c7faea08388357`. Auth checks the artifact digest,
communicates through a private process pipe, and stores the opaque verification
document under Laravel encryption in the Auth database. The provider issues a
single-use code valid for 30 minutes and five attempts. A successful claim
replaces this credential with a Password Provider credential in one transaction.
The initial owner bootstrap reservation remains a separate recovery path.
Revoke or finish live invitations before rotating the application key.

## Editor coverage

Use [the reviewed coverage list](tests/Fixtures/auth-editor-coverage.json) to
review changes to the published contract. It covers the 149 published operations
at this revision. Platform editors reference 119 distinct operations across 16
sections. Dedicated clients cover 20 identity and workload operations and 5
[OAuth consent operations](docs/OAUTH-GRANTS.md). The remaining 5 belong to Storage and CDN. Internal routes and aliases are outside that contract.
Publishing a button cannot grant native access to an endpoint.

The portal requests pages of 20 endpoints so that the first page with the full
menu fits the gateway limit. Upgrade the portal before updating the publication.
Check the initial owner's publication and effective authority with
`php artisan infra:owner-menus --account=<uuid>` after publishing.
