<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Services\Authentication\NativeDeviceApprovalAccess;
use App\Services\Authentication\NativeDeviceAuthorization;
use App\Services\Authentication\NativeOperatorAccess;
use App\Services\Authentication\PortalAccountAccess;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;

final class NativeDeviceLoginController extends Controller
{
    public function __construct(private NativeDeviceAuthorization $authorization) {}

    public function start(Request $request): JsonResponse
    {
        $input = $this->validateInput($request, [
            'client_id' => ['required', 'string', Rule::in([NativeOperatorAccess::CLIENT])],
            'code_challenge' => ['required', 'string', 'regex:/\A[A-Za-z0-9_-]{43}\z/'],
            'code_challenge_method' => ['required', 'string', Rule::in(['S256'])],
        ]);

        return $input === null
            ? $this->result(['error' => 'invalid_request'], 400)
            : $this->result($this->authorization->start($input['code_challenge']));
    }

    public function poll(Request $request): JsonResponse
    {
        $input = $this->validateInput($request, [
            'client_id' => ['required', 'string', Rule::in([NativeOperatorAccess::CLIENT])],
            'device_code' => ['required', 'string', 'regex:/\A[A-Za-z0-9_-]{43}\z/'],
            'code_verifier' => ['required', 'string', 'regex:/\A[A-Za-z0-9._~-]{43,128}\z/'],
            'wait_seconds' => ['sometimes', 'integer', 'min:0', 'max:20'],
        ]);
        if ($input === null || (array_key_exists('wait_seconds', $input) && ! is_int($input['wait_seconds']))) {
            return $this->result(['error' => 'invalid_request'], 400);
        }
        $data = $this->authorization->poll($input['device_code'], $input['code_verifier'], $input['wait_seconds'] ?? 0);

        return $this->result($data, isset($data['error']) ? 400 : 200);
    }

    public function decide(Request $request): JsonResponse
    {
        $claims = $request->attributes->get('bearer_payload', []);
        if (! in_array($claims['token_use'] ?? null, [PortalAccountAccess::USE, NativeDeviceApprovalAccess::USE], true)) {
            return $this->result(['error' => 'access_denied'], 403);
        }
        $input = $this->validateInput($request, [
            'user_code' => ['required', 'string', 'regex:'.NativeDeviceAuthorization::USER_CODE_PATTERN],
            'decision' => ['required', 'string', Rule::in(['approve', 'deny'])],
        ]);
        if ($input === null) {
            return $this->result(['error' => 'invalid_request'], 400);
        }
        if (! $this->authorization->decide($input['user_code'], $input['decision'], $claims)) {
            return $this->result(['error' => 'invalid_user_code'], 409);
        }

        return $this->result(['status' => $input['decision'] === 'approve' ? 'approved' : 'denied']);
    }

    /** @param array<string, list<mixed>> $rules */
    private function validateInput(Request $request, array $rules): ?array
    {
        if (! $request->isJson() || $request->query() !== [] || strlen($request->getContent()) > 512) {
            return null;
        }
        $input = $request->json()->all();
        if (array_diff_key($input, $rules) !== []) {
            return null;
        }
        $validator = Validator::make($input, $rules);

        return $validator->fails() ? null : $validator->validated();
    }

    private function result(array $document, int $status = 200): JsonResponse
    {
        return response()->json($document, $status, ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache']);
    }
}
