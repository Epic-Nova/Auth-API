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
