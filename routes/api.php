<?php

use App\Http\Controllers\APIVersionController;
use App\Http\Controllers\v1\AccountController;
use App\Http\Controllers\v1\AccountInvitationController;
use App\Http\Controllers\v1\AccountRoleController;
use App\Http\Controllers\v1\AccountSettingsController;
use App\Http\Controllers\v1\AccountSettingsProfileController;
use App\Http\Controllers\v1\ApprovalEntityController;
use App\Http\Controllers\v1\AttachableDataController;
use App\Http\Controllers\v1\AuthenticationBootstrapController;
use App\Http\Controllers\v1\AuthenticationChallengeController;
use App\Http\Controllers\v1\AuthenticationController;
use App\Http\Controllers\v1\AuthenticationProviderContractController;
use App\Http\Controllers\v1\AuthenticationProviderController;
use App\Http\Controllers\v1\AuthorisationController;
use App\Http\Controllers\v1\BanController;
use App\Http\Controllers\v1\CdnContentAccessController;
use App\Http\Controllers\v1\CdnReadPolicyController;
use App\Http\Controllers\v1\CelestiaInstanceController;
use App\Http\Controllers\v1\DeploymentTokenController;
use App\Http\Controllers\v1\EndpointDiscoveryController;
use App\Http\Controllers\v1\HostedProviderCredentialController;
use App\Http\Controllers\v1\HostedProviderWorkloadLeaseController;
use App\Http\Controllers\v1\InternalDeploymentAccessController;
use App\Http\Controllers\v1\NativeDeviceLoginController;
use App\Http\Controllers\v1\NativeDeviceSessionApprovalController;
use App\Http\Controllers\v1\NetworkApplicationController;
use App\Http\Controllers\v1\NetworkServerProfileController;
use App\Http\Controllers\v1\NovaVerseInboxController;
use App\Http\Controllers\v1\OAuthClientManagementController;
use App\Http\Controllers\v1\OAuthController;
use App\Http\Controllers\v1\OAuthGrantController;
use App\Http\Controllers\v1\OwnerReservationController;
use App\Http\Controllers\v1\ProfileController;
use App\Http\Controllers\v1\ServerLoginController;
use App\Http\Controllers\v1\ShardController;
use App\Http\Controllers\v1\StorageCatalogController;
use App\Http\Controllers\v1\SyntheticProbeController;
use App\Http\Middleware\AuthenticateAccountSettings;
use App\Services\Authentication\LoginProfileSelection;
use Illuminate\Support\Facades\Route;

Route::post('/v1/server-login', [ServerLoginController::class, 'store'])->middleware('throttle:10,1,server-login');
Route::get('/v1/server-login/profile/{shard}', [ServerLoginController::class, 'profile'])
    ->where('shard', '[A-Za-z0-9][A-Za-z0-9._:-]{0,254}')
    ->middleware('throttle:60,1,workload-profile');
Route::match(['GET', 'PUT'], '/v1/internal/package-registry/{shard}/{area}', [ServerLoginController::class, 'registryState'])
    ->where(['shard' => '[a-z0-9][a-z0-9._-]{1,95}', 'area' => 'state|assignments'])
    ->middleware('throttle:240,1,package-registry-state');
Route::post('/v1/internal/novaverse/invitations/claim', [OwnerReservationController::class, 'claimInvitation'])
    ->middleware('throttle:30,1,novaverse-claim');
Route::post('/v1/internal/novaverse/team/access', [OwnerReservationController::class, 'teamAccess'])
    ->middleware('throttle:240,1,novaverse-team');
Route::post('/v1/internal/novaverse/inbox/attachments/{action}', NovaVerseInboxController::class)
    ->where('action', 'read|store')
    ->middleware('throttle:240,1,novaverse-inbox');
Route::post('/v1/internal/probes/token', [SyntheticProbeController::class, 'token'])
    ->middleware('throttle:30,1,synthetic-probes-token');
Route::get('/v1/internal/probes/auth-api/{check}', [SyntheticProbeController::class, 'check'])
    ->whereIn('check', SyntheticProbeController::CHECKS)
    ->middleware('throttle:240,1,synthetic-probes-read');
Route::post('/v1/internal/workload/verify', [ServerLoginController::class, 'verifyInfrastructureAccess'])
    ->middleware('throttle:600,1,workload-verifier');
Route::post('/v1/authentication/deployment-token', DeploymentTokenController::class)
    ->middleware('throttle:30,1,deployment-token');
Route::post('/v1/internal/deployment/context', [InternalDeploymentAccessController::class, 'context'])
    ->middleware('throttle:deployment-verifier');
Route::post('/v1/internal/deployment/verify', InternalDeploymentAccessController::class)
    ->middleware('throttle:deployment-verifier');
Route::post('/v1/internal/cdn/verify', CdnContentAccessController::class)
    ->middleware('throttle:600,1,cdn-verifier');
Route::post('/v1/internal/cdn/verify-batch', [CdnContentAccessController::class, 'batch'])
    ->middleware('throttle:600,1,cdn-verifier');
Route::post('/v1/internal/authentication-providers/credentials', HostedProviderCredentialController::class)
    ->middleware('throttle:120,1,hosted-provider-credentials');
Route::post('/v1/internal/authentication-providers/workload-lease', HostedProviderWorkloadLeaseController::class)
    ->middleware('throttle:60,1,hosted-provider-workload-lease');
Route::get('/v1/network-admin/mesh/snapshot', [CelestiaInstanceController::class, 'operatorSnapshot'])
    ->middleware(['auth.bearer', 'throttle:60,1,native-mesh-snapshot']);
Route::get('/v1/network-admin/applications', [NetworkApplicationController::class, 'index'])
    ->middleware(['throttle:60,1,owned-applications', 'auth.bearer']);
Route::match(['GET', 'PUT'], '/v1/network-admin/applications/{application}/scaling', [NetworkApplicationController::class, 'scaling'])
    ->whereUuid('application')
    ->middleware(['throttle:60,1,owned-scaling', 'auth.bearer']);

Route::middleware(['throttle:60,1,owned-server-profiles', 'auth.bearer'])->prefix('/v1/network-admin/server-profiles')->group(function (): void {
    Route::get('/', [NetworkServerProfileController::class, 'index']);
    Route::post('/', [NetworkServerProfileController::class, 'store']);
    Route::post('/hosted', [NetworkServerProfileController::class, 'createHosted']);
    Route::get('/{application}', [NetworkServerProfileController::class, 'show'])->whereUuid('application');
    Route::patch('/{application}', [NetworkServerProfileController::class, 'update'])->whereUuid('application');
    Route::get('/{application}/attachments', [NetworkServerProfileController::class, 'attachments'])->whereUuid('application');
    Route::get('/{application}/temporary-attachments', [NetworkServerProfileController::class, 'attachments'])->whereUuid('application')
        ->name('network-admin.server-profiles.temporary');
});

Route::get('/v1/authentication/bootstrap', [AuthenticationBootstrapController::class, 'show'])
    ->middleware('throttle:60,1,nova-auth-bootstrap');
Route::get('/v1/authentication-providers/contracts', [AuthenticationProviderContractController::class, 'index'])
    ->middleware('throttle:60,1,nova-auth-contracts');
Route::post('/v1/authentication/reservations/check', [OwnerReservationController::class, 'check'])
    ->middleware('throttle:30,1,owner-check');
Route::post('/v1/authentication/reservations/claim', [OwnerReservationController::class, 'claim'])
    ->middleware('throttle:10,1,owner-claim');
Route::post('/v1/authentication/challenges', [AuthenticationChallengeController::class, 'start'])
    ->middleware('throttle:10,1,nova-auth-start');
Route::post('/v1/authentication/challenges/{challengeId}/steps/{stepId}', [AuthenticationChallengeController::class, 'submit'])
    ->where(['challengeId' => '[A-Za-z0-9_-]{43}', 'stepId' => 'password|totp|'.LoginProfileSelection::STEP])
    ->middleware('throttle:30,1,nova-auth-submit');
Route::post('/v1/authentication/exchange', [AuthenticationChallengeController::class, 'exchange'])
    ->middleware('throttle:20,1,nova-auth-exchange');
Route::post('/v1/authentication/password/reset/request', [AuthenticationChallengeController::class, 'requestReset'])
    ->middleware('throttle:10,1,nova-password-reset-request');
Route::post('/v1/authentication/password/reset/complete', [AuthenticationChallengeController::class, 'completeReset'])
    ->middleware('throttle:10,1,nova-password-reset-complete');

Route::prefix('v1/native-login')->controller(NativeDeviceLoginController::class)->group(function (): void {
    Route::post('/device-authorization', 'start')->middleware('throttle:12,1,native-device-authorization');
    Route::post('/device-token', 'poll')->middleware('throttle:180,1,native-device-token');
    Route::post('/decision', 'decide')->middleware(['auth.bearer', 'throttle:12,1,native-device-decision']);
});
Route::post('/v1/native-login/session-approval', NativeDeviceSessionApprovalController::class)
    ->middleware('throttle:60,1,native-device-session-approval');

Route::prefix('v1/account/settings')->controller(AccountSettingsController::class)
    ->middleware(['throttle:120,1,account-settings', AuthenticateAccountSettings::class])
    ->where(['provider' => 'com\.epicnova\.authentication_provider\.[a-z][a-z0-9-]{0,39}', 'field' => '[A-Za-z0-9_][A-Za-z0-9._-]{0,64}', 'id' => '[A-Za-z0-9]{26}'])
    ->group(function (): void {
        Route::get('/', 'show');
        Route::get('/status-roles', 'statusRoles');
        Route::get('/profiles', [AccountSettingsProfileController::class, 'index']);
        Route::post('/profiles', [AccountSettingsProfileController::class, 'store']);
        Route::patch('/profiles/{profileId}', [AccountSettingsProfileController::class, 'update'])->whereUlid('profileId');
        Route::delete('/profiles/{profileId}', [AccountSettingsProfileController::class, 'destroy'])->whereUlid('profileId');
        Route::post('/fields/{field}/values', 'createValue');
        Route::patch('/fields/{field}/values/{id}', 'updateValue');
        Route::delete('/fields/{field}/values/{id}', 'deleteValue');
        Route::post('/providers/{provider}/enrollment', 'startEnrollment');
        Route::post('/providers/{provider}/enrollment/confirm', 'confirmEnrollment');
        Route::delete('/providers/{provider}/enrollment', 'disableEnrollment');
    });

Route::get('/v1/discovery/endpoints/resolve', [EndpointDiscoveryController::class, 'resolve'])
    ->middleware('throttle:deployment-verifier')->name('discovery.endpoints.resolve');
Route::prefix('v1/discovery/endpoints')->controller(EndpointDiscoveryController::class)
    ->middleware('throttle:60,1,endpoint-discovery')->group(function (): void {
        Route::get('/', 'index')->name('discovery.endpoints.index');
        Route::get('/{operation}', 'show')
            ->where('operation', '[a-z][a-z0-9-]{0,31}(?:\.[a-z][a-z0-9-]{0,31}){1,4}')
            ->name('discovery.endpoints.show');
    });

Route::prefix('v1/storage')->controller(StorageCatalogController::class)
    ->middleware(['auth.bearer', 'throttle:60,1,storage-catalog'])->group(function (): void {
        Route::get('/status', 'status');
        Route::get('/item-definition', 'definition');
    });

Route::match(['GET', 'PUT', 'DELETE'], '/v1/cdn/read-policies', CdnReadPolicyController::class)
    ->middleware('throttle:60,1,cdn-read-policy-management');

Route::prefix('v1/shards')->controller(ShardController::class)->group(function (): void {
    Route::get('/', 'index');
    Route::get('/lookup', 'lookup');
    Route::get('/list', 'list');
    Route::middleware(['auth.bearer', 'required.role:com.epicnova.roles.admin'])->group(function (): void {
        Route::post('/', 'store');
        Route::post('/create', 'store');
        Route::match(['PUT', 'PATCH'], '/{id}', 'update')->where('id', '[A-Za-z0-9][A-Za-z0-9._:-]{0,254}');
        Route::delete('/{id}', 'destroy')->where('id', '[A-Za-z0-9][A-Za-z0-9._:-]{0,254}');
    });
    Route::get('/{id}', 'show')->where('id', '[A-Za-z0-9][A-Za-z0-9._:-]{0,254}');
});

Route::prefix('v1/authorisation')->controller(AuthorisationController::class)->group(function (): void {
    Route::get('/', 'index');
    Route::get('/lookup', 'lookup');
    Route::get('/list', 'list');
    Route::post('/', 'store');
    Route::post('/create', 'store');
    Route::match(['PUT', 'PATCH'], '/update', 'update');
    Route::delete('/delete', 'destroy');
    Route::get('/index-scope', 'indexScope');
    Route::get('/lookup-scope', 'lookupScope');
    Route::get('/list-scope', 'listScope');
    Route::post('/create-scope', 'createScope');
    Route::match(['PUT', 'PATCH'], '/update-scope', 'updateScope');
    Route::delete('/delete-scope', 'deleteScope');
    Route::get('/index-permission', 'indexPermission');
    Route::get('/lookup-permission', 'lookupPermission');
    Route::get('/list-permission', 'listPermission');
    Route::post('/create-permission', 'createPermission');
    Route::match(['PUT', 'PATCH'], '/update-permission', 'updatePermission');
    Route::delete('/delete-permission', 'deletePermission');
    Route::get('/{id}', 'show')->where('id', '[-\w.:]+');
    Route::match(['PUT', 'PATCH'], '/{id}', 'update')->where('id', '[-\w.:]+');
    Route::delete('/{id}', 'destroy')->where('id', '[-\w.:]+');
});

Route::prefix('v1/authentication')->controller(AuthenticationController::class)->group(function (): void {
    Route::get('/', 'index');
    Route::get('/index', 'index');
    Route::post('/login', 'login')->middleware('throttle:30,1,authentication-login');
    Route::post('/refresh', 'refresh')->middleware('throttle:30,1,authentication-refresh');
    Route::middleware('auth.bearer')->group(function (): void {
        Route::post('/logout', 'logout');
        Route::post('/validate', 'validate');
        Route::post('/introspect', 'introspect');
        Route::delete('/revoke', 'revoke');
        Route::get('/list-impersonations', 'listImpersonations');
        Route::post('/impersonate', 'impersonate');
        Route::delete('/revoke-impersonation', 'revokeImpersonation');
        Route::get('/list-delegation', 'listDelegation');
        Route::post('/delegate', 'delegate');
        Route::delete('/revoke-delegation', 'revokeDelegation');

        Route::middleware('required.permission:Auth.Session.Manage')->group(function (): void {
            Route::get('/lookup-issued-tokens', 'lookupIssuedTokens');
            Route::delete('/revoke-issued-token', 'revokeIssuedToken');
            Route::delete('/revoke-all-issued-tokens', 'revokeAllIssuedTokens');
            Route::get('/lookup-update-logs', 'lookupUpdateLogs');
            Route::post('/create-update-log', 'createUpdateLog');
            Route::put('/update-update-log', 'updateUpdateLog');
            Route::delete('/delete-update-log', 'deleteUpdateLog');
        });
    });
});

Route::prefix('v1/oauth-management/clients')->controller(OAuthClientManagementController::class)
    ->middleware(['auth.bearer', 'throttle:60,1,oauth-management'])->group(function (): void {
        Route::get('/', 'index');
        Route::post('/', 'store');
        Route::get('/{client}', 'show')->whereUuid('client');
        Route::patch('/{client}', 'update')->whereUuid('client');
        Route::delete('/{client}', 'destroy')->whereUuid('client');
    });

Route::prefix('v1/oauth/grants')->controller(OAuthGrantController::class)
    ->middleware(['auth.bearer', 'throttle:60,1,oauth-grants'])->group(function (): void {
        Route::get('/catalog', 'catalog');
        Route::post('/request', 'requestGrant');
        Route::post('/decision', 'decision');
        Route::get('/list', 'index');
        Route::delete('/{id}', 'revoke')->whereUuid('id');
    });

Route::prefix('v1/oauth')->controller(OAuthController::class)->group(function (): void {
    Route::get('/', 'index');
    Route::get('/index', 'index');
    Route::post('/token', 'token');
    Route::post('/introspect', 'introspect');
    Route::post('/provision-application', 'provisionApplication');
    Route::post('/device-authorize', 'deviceAuthorize');
    Route::get('/device-approve', 'deviceApprove');
    Route::post('/device-approve', 'deviceApprove');
    Route::post('/device-token', 'deviceToken');
});

Route::get('/v1/internal/celestia/replica-plan', [CelestiaInstanceController::class, 'replicaPlan'])
    ->middleware(['auth.bearer', 'throttle:120,1,mesh-replica-plans']);

Route::prefix('v1/celestia-instances')->controller(CelestiaInstanceController::class)
    ->middleware('auth.bearer')->group(function (): void {
        Route::get('/', 'index');
        Route::get('/index', 'index');
        Route::post('/heartbeat', 'heartbeat');
        Route::get('/election', 'election')->middleware('required.permission:mesh.registry.read');
        Route::get('/update-manifest', 'updateManifest')->middleware('required.permission:celestia.update.read');
    });

Route::prefix('v1/attachable-data')->controller(AttachableDataController::class)->group(function (): void {
    Route::get('/', 'index');
    Route::get('/index', 'index');
    Route::get('/lookup', 'lookup');
    Route::get('/lookup-temporary', 'lookupTemporary');
    Route::post('/', 'store');
    Route::post('/create-type', 'createType');
    Route::match(['PUT', 'PATCH'], '/update-type', 'updateType');
    Route::delete('/delete-type', 'deleteType');
    Route::match(['PUT', 'PATCH'], '/update', 'update');
    Route::post('/attach', 'attach');
    Route::delete('/detach', 'detach');
    Route::post('/attach-temporary', 'attachTemporary');
    Route::match(['PUT', 'PATCH'], '/update-temporary', 'updateTemporary');
    Route::delete('/detach-temporary', 'detachTemporary');
    Route::post('/create-data', 'createData');
    Route::match(['PUT', 'PATCH'], '/update-data', 'updateData');
    Route::delete('/delete-data', 'deleteData');

    $identifier = '(?:[A-Za-z0-9]{26}|[A-Fa-f0-9-]{36}|[0-9]{1,20})';
    Route::get('/{id}', 'show')->where('id', $identifier);
    Route::match(['PUT', 'PATCH'], '/{id}', 'update')->where('id', $identifier);
    Route::delete('/{id}', 'destroy')->where('id', $identifier);
});

Route::middleware(['auth.bearer', 'required.role:com.epicnova.roles.admin'])->group(function (): void {
    Route::get('/v1/account-invitations', [AccountInvitationController::class, 'index']);
    Route::post('/v1/account-invitations', [AccountInvitationController::class, 'store'])->middleware('throttle:20,1,account-invitations');
    Route::delete('/v1/account-invitations/{id}', [AccountInvitationController::class, 'destroy'])->whereUuid('id');
    Route::get('/v1/accounts/{id}/roles', [AccountRoleController::class, 'index'])->whereUuid('id');
    Route::post('/v1/accounts/{id}/roles', [AccountRoleController::class, 'store'])->whereUuid('id');
    $features = [
        'accounts' => [AccountController::class, [
            'GET' => ['list' => 'list', 'lookup' => 'lookup', 'lookup-note' => 'lookupNote', 'list-notes' => 'listNotes'],
            'POST' => ['create-note' => 'createNote'],
            'PUT' => ['update-note' => 'updateNote'],
            'DELETE' => ['delete-note' => 'deleteNote'],
        ]],
        'authentication-providers' => [AuthenticationProviderController::class, [
            'GET' => ['lookup' => 'lookup', 'list' => 'list', 'index-attached' => 'indexAttached', 'index-blacklist' => 'indexBlacklist'],
            'POST' => ['call' => 'call', 'attach' => 'attach', 'blacklist' => 'blacklist'],
            'PUT' => ['update-attachment' => 'updateAttachment'],
            'DELETE' => ['detach' => 'detach', 'unblacklist' => 'unblacklist'],
        ]],
        'approval-entities' => [ApprovalEntityController::class, [
            'GET' => ['lookup' => 'lookup', 'list' => 'list', 'list-data' => 'listData'],
            'POST' => ['create-data' => 'createData'],
            'PUT' => ['update-data' => 'updateData'],
            'DELETE' => ['delete-data' => 'deleteData'],
        ]],
        'profiles' => [ProfileController::class, [
            'GET' => ['lookup' => 'lookup', 'list' => 'list', 'lookup-reserved' => 'lookupReserved', 'lookup-rejected' => 'lookupRejected'],
            'POST' => ['reserve' => 'reserve', 'reject' => 'reject'],
            'DELETE' => ['unreserve' => 'unreserve', 'unreject' => 'unreject'],
        ]],
        'bans' => [BanController::class, [
            'GET' => [
                'lookup' => 'lookup', 'list' => 'list', 'index-appeals' => 'indexAppeals', 'lookup-appeal' => 'lookupAppeal',
                'list-appeal' => 'listAppeal', 'index-evidences' => 'indexEvidences', 'lookup-evidence' => 'lookupEvidence', 'list-evidence' => 'listEvidence',
            ],
            'POST' => ['create-appeal' => 'createAppeal', 'create-evidence' => 'createEvidence'],
            'PUT' => ['update-appeal' => 'updateAppeal', 'update-evidence' => 'updateEvidence'],
            'DELETE' => ['delete-appeal' => 'deleteAppeal', 'delete-evidence' => 'deleteEvidence'],
        ]],
    ];
    $identifier = '(?:[A-Za-z0-9]{26}|[A-Fa-f0-9-]{36}|[0-9]{1,20})';
    foreach ($features as $feature => [$controller, $actions]) {
        Route::prefix('v1/'.$feature)->controller($controller)->group(function () use ($actions, $identifier): void {
            Route::get('/', 'index');
            Route::get('/index', 'index');
            Route::post('/', 'store');
            Route::post('/create', 'store');
            foreach ($actions as $verb => $paths) {
                foreach ($paths as $path => $method) {
                    Route::match([$verb], '/'.$path, $method);
                }
            }
            Route::get('/{id}', 'show')->where('id', $identifier);
            Route::match(['PUT', 'PATCH'], '/{id}', 'update')->where('id', $identifier);
            Route::delete('/{id}', 'destroy')->where('id', $identifier);
        });
    }
});

Route::get('/{version}', [APIVersionController::class, 'index'])->whereIn('version', ['v1']);
