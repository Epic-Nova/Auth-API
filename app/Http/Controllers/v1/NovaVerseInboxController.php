<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\OAuthClient;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;

final class NovaVerseInboxController extends Controller
{
    private const array TYPES = [
        'message' => AttachableData::INBOX_MESSAGE,
        'reply' => AttachableData::INBOX_REPLY,
    ];

    public function __invoke(Request $request, string $action): JsonResponse
    {
        $client = $this->authenticate($request);
        abort_unless($request->isJson() && $request->query() === [], 400);
        abort_if(strlen($request->getContent()) > 4194304, 413);
        $definitions = AttachableData::query()->whereIn('AttachableDataName', self::TYPES)
            ->where('AttachableForType', 'OAuthClient')->where('AccessType', 'NoAccess')
            ->where('AttachableDataCategory', 'NovaVerse Inbox')->where('bCanHaveMultiple', true)
            ->where('MaxAllowedCharacters', AttachableData::INBOX_LIMIT)->count();
        abort_unless($definitions === count(self::TYPES), 503);

        $rules = [
            'entries' => ['required', 'array', 'list', 'max:50'],
            'entries.*' => ['array:id,kind'.($action === 'store' ? ',value' : '')],
            'entries.*.id' => ['required', 'string', 'ulid', 'distinct', 'lowercase'],
            'entries.*.kind' => ['required', 'string', Rule::in(array_keys(self::TYPES))],
        ];
        if ($action === 'store') {
            $rules['entries.*.value'] = ['required', 'string', 'max:'.AttachableData::INBOX_LIMIT];
        }
        $entries = $request->validate($rules)['entries'];

        if ($action === 'store') {
            foreach ($entries as $entry) {
                abort_unless($this->encryptedEnvelope($entry['value']), 422);
            }
            $this->store($client, $entries);
        }

        $values = AttachedData::query()->where('AttachedOn', 'OAuthClient')
            ->where('AttachedOnIdentifier', $client)->whereIn('AttachedDataType', self::TYPES)
            ->whereKey(array_column($entries, 'id'))->get()->keyBy('AttachedDataIdentifier');
        $output = [];
        foreach ($entries as $entry) {
            $row = $values->get($entry['id']);
            if ($row && $row->AttachedDataType === self::TYPES[$entry['kind']]) {
                $output[] = ['id' => $entry['id'], 'kind' => $entry['kind'], 'value' => $row->AttachedData];
            }
        }

        return response()->json(['entries' => $output])->header('Cache-Control', 'private, no-store');
    }

    private function authenticate(Request $request): string
    {
        $id = $request->getUser();
        $secret = $request->getPassword();
        abort_unless(is_string($id) && Str::isUuid($id) && in_array($id, config('services.novaverse_inbox_clients', []), true)
            && is_string($secret) && $secret !== '' && strlen($secret) <= 1024, 401);

        $client = OAuthClient::query()->where('IsActive', true)->whereNull('DeveloperOwnerId')->find($id);
        abort_unless($client?->getKey() === $id && Hash::check($secret, $client->ClientSecretHash), 401);

        return $id;
    }

    /** @param list<array{id:string,kind:string,value:string}> $entries */
    private function store(string $client, array $entries): void
    {
        DB::connection('AuthConnection')->transaction(function () use ($client, $entries): void {
            $existing = AttachedData::query()->whereKey(array_column($entries, 'id'))
                ->lockForUpdate()->get()->keyBy('AttachedDataIdentifier');
            foreach ($entries as $entry) {
                $attributes = [
                    'AttachedDataIdentifier' => $entry['id'],
                    'AttachedOn' => 'OAuthClient',
                    'AttachedOnIdentifier' => $client,
                    'AttachedDataType' => self::TYPES[$entry['kind']],
                    'AttachedData' => $entry['value'],
                ];
                $row = $existing->get($entry['id']);
                if ($row !== null) {
                    abort_unless($row->only(array_keys($attributes)) === $attributes, 409);

                    continue;
                }
                AttachedData::query()->create($attributes);
            }
        }, 3);
    }

    /** The site keeps the key and authenticates the ciphertext on every read. */
    private function encryptedEnvelope(string $value): bool
    {
        $envelope = json_decode((string) base64_decode($value, true), true, 3);

        return strlen($value) <= AttachableData::INBOX_LIMIT && is_array($envelope)
            && array_keys($envelope) === ['iv', 'value', 'mac', 'tag']
            && is_string($envelope['iv']) && strlen((string) base64_decode($envelope['iv'], true)) === 16
            && is_string($envelope['value']) && $envelope['value'] !== '' && base64_decode($envelope['value'], true) !== false
            && is_string($envelope['mac']) && preg_match('/^[0-9a-f]{64}$/D', $envelope['mac']) === 1
            && $envelope['tag'] === '';
    }
}
