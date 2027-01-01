<?php

namespace App\Console\Commands;

use App\Models\Authorisation\AuthenticatablePermissionReference;
use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Models\Authorisation\Permission;
use App\Models\Authorisation\Role;
use App\Services\Authentication\PortalAccountAccess;
use App\Services\Authentication\RegistrationProvider;
use App\Services\DashboardSchemaPublication;
use App\Services\EndpointSchemaManifest;
use App\Services\EndpointSchemaPublication;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

final class OwnerMenusCommand extends Command
{
    protected $signature = 'infra:owner-menus {--account=} {--grant-platform-admin} {--grant-session-management} {--grant-data-management}';

    protected $description = 'Check published Auth controls and manage explicit initial owner grants';

    public function handle(NetworkApplicationOwnership $access, EndpointSchemaPublication $publication, RegistrationProvider $provider, PortalAccountAccess $portal): int
    {
        $id = (string) $this->option('account');
        $installed = $publication->publishedSchema();
        $contracts = EndpointSchemaManifest::contracts();
        $sections = array_column($installed['dashboard']['sections'] ?? [], 'id');
        $expected = DashboardSchemaPublication::project(DashboardSchemaPublication::auth(), array_keys($contracts));
        if (($installed['route_prefix'] ?? null) !== 'auth' || ($installed['dashboard'] ?? null) !== $expected
            || count($installed['operations'] ?? []) !== count($contracts)
            || array_diff(['accounts', 'roles', 'permissions', 'scopes', 'invitations'], $sections) || ! $provider->installed()) {
            $this->error('Auth menus or registration provider missing. Upgrade Auth and publish its schema.');

            return self::FAILURE;
        }
        foreach ($contracts as $operation => $contract) {
            if (($installed['operations'][$operation] ?? null) !== $contract) {
                $this->error('Auth operation metadata is stale. Republish the schema.');

                return self::FAILURE;
            }
        }
        $this->info('Published Auth sections: '.implode(', ', $sections));
        if (! Str::isUuid($id) || ! DB::connection('AuthConnection')->table('OwnerReservations')
            ->where('Singleton', 1)->where('Network', config('infrastructure.auth_shard_identifier'))
            ->where('AccountIdentifier', $id)->whereNotNull('ClaimedAt')->whereNull('CodeMac')->exists()
            || ! $access->eligibleOwner($id) || BannedAuthenticatable::blocksGlobalAccess($id)) {
            $this->error('The initial network owner has not activated or is no longer eligible.');

            return self::FAILURE;
        }
        $role = NetworkApplicationOwnership::PLATFORM_ADMIN;
        $session = $this->option('grant-session-management');
        $data = $this->option('grant-data-management');
        if ((int) $session + (int) $data + (int) $this->option('grant-platform-admin') > 1) {
            $this->error('Review and apply one owner grant at a time.');

            return self::FAILURE;
        }
        if ($session || $data) {
            $permission = $session ? 'Auth.Session.Manage' : 'AttachableData.Manage';
            if (! $access->eligibleOwner($id, role: $role)
                || ! Permission::query()->whereKey($permission)->where('bIsActive', true)->exists()
                || ($data && ! Role::query()->whereKey('TrustedApplicationsOnly')->exists())) {
                $this->error('Check platform administration and the active permission catalogue.');

                return self::FAILURE;
            }
            DB::connection('RestrictionsConnection')->transaction(function () use ($id, $permission, $data): void {
                if ($data) {
                    AuthenticatableRoleReference::query()->firstOrCreate(
                        ['AuthenticatableIdentifier' => $id, 'RoleIdentifier' => 'TrustedApplicationsOnly'],
                        ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()],
                    );
                }
                AuthenticatablePermissionReference::query()->firstOrCreate(
                    ['AuthenticatableIdentifier' => $id, 'PermissionIdentifier' => $permission],
                    ['AuthenticatablePermissionReferenceIdentifier' => (string) Str::ulid()],
                );
            });
        }
        if ($this->option('grant-platform-admin')) {
            if (! Role::query()->whereKey($role)->exists()) {
                return self::FAILURE;
            }
            AuthenticatableRoleReference::query()->firstOrCreate(
                ['AuthenticatableIdentifier' => $id, 'RoleIdentifier' => $role],
                ['AuthenticatableRoleReferenceIdentifier' => (string) Str::ulid()],
            );
        }

        $this->info($access->eligibleOwner($id, role: $role)
            ? 'Initial owner has platform administration. Sign out and sign in again after any role change.'
            : 'Network administration only. Account administration requires an explicit platform administrator grant.');

        $grants = $portal->privileges($access->eligibleOwner($id)->authenticatable);
        $this->info('Session management: '.(in_array('Auth.Session.Manage', $grants['Permissions'], true) ? 'granted' : 'not granted'));
        $this->info('Data management: '.(in_array('TrustedApplicationsOnly', $grants['Roles'], true)
            && in_array('AttachableData.Manage', $grants['Permissions'], true) ? 'granted' : 'not granted'));

        return self::SUCCESS;
    }
}
