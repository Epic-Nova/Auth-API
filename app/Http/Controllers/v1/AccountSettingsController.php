<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Http\Requests\v1\ChangeAccountSettingsRequest;
use App\Services\Authentication\AccountSettings;
use App\Services\Authentication\AccountTotpEnrollment;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class AccountSettingsController extends Controller
{
    public function __construct(private AccountSettings $settings, private AccountTotpEnrollment $providers) {}

    public function show(Request $request): JsonResponse
    {
        return response()->json($this->settings->summary($this->session($request)['account']));
    }

    public function statusRoles(Request $request): JsonResponse
    {
        return response()->json([
            'roles' => $this->session($request)['account']->authenticatable
                ->roles()->orderBy('Roles.RoleIdentifier')->pluck('Roles.RoleIdentifier'),
        ]);
    }

    public function createValue(ChangeAccountSettingsRequest $request, string $field): JsonResponse
    {
        $this->settings->change($this->session($request)['account'], $field, 'Create', value: $request->validated('value'));

        return $this->show($request);
    }

    public function updateValue(ChangeAccountSettingsRequest $request, string $field, string $id): JsonResponse
    {
        $this->settings->change($this->session($request)['account'], $field, 'Update', $id, $request->validated('value'));

        return $this->show($request);
    }

    public function deleteValue(Request $request, string $field, string $id): JsonResponse
    {
        $this->settings->change($this->session($request)['account'], $field, 'Delete', $id);

        return $this->show($request);
    }

    public function startEnrollment(ChangeAccountSettingsRequest $request, string $provider): JsonResponse
    {
        return response()->json($this->providers->start($this->session($request), $provider, $request->validated('fields.password')));
    }

    public function confirmEnrollment(ChangeAccountSettingsRequest $request, string $provider): JsonResponse
    {
        $this->providers->confirm($this->session($request), $provider, $request->validated('ticket'), $request->validated('fields.code'));

        return $this->show($request);
    }

    public function disableEnrollment(ChangeAccountSettingsRequest $request, string $provider): JsonResponse
    {
        $this->providers->disable($this->session($request), $provider, $request->validated('fields.code'));

        return $this->show($request);
    }

    private function session(Request $request): array
    {
        return $request->attributes->get('account_settings_session');
    }
}
