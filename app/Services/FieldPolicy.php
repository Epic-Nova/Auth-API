<?php

namespace App\Services;

use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Additional restrictions. The route's usual authentication, role and ownership checks still apply. */
final class FieldPolicy
{
    public function handle(Request $request, array $claims, Closure $next): Response
    {
        $rules = config('developer.field_policies', []);
        if ($rules === []) {
            return $next($request);
        }
        $route = $request->route();
        $operation = app(ControllerCatalogue::class)->operation($route, $request->method() === 'HEAD' ? 'GET' : $request->method());
        $id = $operation['id'];
        if (! array_key_exists($id, $rules)) {
            return $next($request);
        }
        $claims += config('developer.context', []);
        $grants = [];
        foreach ($rules[$id] as $rule) {
            $resource = isset($rule['parameter']) ? $route->parameter($rule['parameter']) : 'collection';
            if (! is_string($resource) || $resource === '' || ($rule['resource'] ?? null) !== $resource) {
                continue;
            }
            foreach (['Network', 'Environment', 'Deployment'] as $key) {
                if (! is_string($claims[$key] ?? null) || $claims[$key] === '' || ($rule[$key] ?? null) !== $claims[$key]) {
                    continue 2;
                }
            }
            if (app(NetworkApplicationOwnership::class)->verifiedAccountWithRole($claims, $rule['role'])) {
                $grants = array_merge($grants, array_intersect($rule['permissions'], $claims['Permissions'] ?? []));
            }
        }
        abort_unless(FieldAccess::allows($grants, $id, 'X'), 403);
        foreach (array_keys($request->all() + $route->parameters()) as $key) {
            $mode = $operation['fields'][$key] ?? null;
            abort_unless($mode && FieldAccess::allows($grants, $id.'.'.$key, $mode), 403);
        }
        $response = $next($request);
        abort_unless($response instanceof JsonResponse, 403);
        if ($response->isSuccessful() && $response->getStatusCode() !== 204) {
            $payload = $response->getData();
            abort_unless(is_object($payload), 403);
            $response->setData($this->project($payload, $id, $grants));
        }

        return $response;
    }

    private function items(array $items, string $key, array $grants): array
    {
        return array_map(fn ($item) => match (true) {
            is_object($item) => $this->project($item, $key, $grants),
            is_array($item) => $this->items($item, $key, $grants),
            default => $item,
        }, $items);
    }

    private function project(object $data, string $prefix, array $grants): object
    {
        $result = new \stdClass;
        foreach ($data as $field => $value) {
            $key = $prefix.'.'.$field;
            if (! FieldAccess::allows($grants, $key, 'R')) {
                continue;
            }
            if (is_object($value)) {
                $result->$field = $this->project($value, $key, $grants);
            } elseif (is_array($value)) {
                $result->$field = $this->items($value, $key, $grants);
            } else {
                $result->$field = $value;
            }
        }

        return $result;
    }
}
