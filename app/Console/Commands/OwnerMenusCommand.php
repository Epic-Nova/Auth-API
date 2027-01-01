<?php

namespace App\Console\Commands;

use App\Models\Authorisation\AuthenticatableRoleReference;
use App\Models\Authorisation\BannedAuthenticatable;
use App\Models\Authorisation\Role;
use App\Services\Authentication\RegistrationProvider;
use App\Services\EndpointSchemaPublication;
use App\Services\NetworkApplicationOwnership;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

final class OwnerMenusCommand extends Command
{
    protected $signature = 'infra:owner-menus {--account=} {--grant-platform-admin}';

    protected $description = 'Check Auth menus, optionally grant the claimed first owner platform administration';

    public function handle(NetworkApplicationOwnership $access, EndpointSchemaPublication $publication, RegistrationProvider $provider): int
    {
        $id = (string) $this->option('account');
        $sections = array_column($publication->publishedSchema()['dashboard']['sections'] ?? [], 'id');
        if (array_diff(['accounts', 'roles', 'permissions', 'scopes', 'invitations'], $sections) || ! $provider->installed()) {
            $this->error('Auth menus or registration provider missing. Upgrade Auth and publish its schema.');

            return self::FAILURE;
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

        return self::SUCCESS;
    }
}
