<?php

namespace App\Services;

use Illuminate\Routing\Route;
use Illuminate\Support\Str;
use ReflectionMethod;

final class ControllerCatalogue
{
    private array $contracts = [];

    public function __construct()
    {
        foreach (EndpointSchemaManifest::contracts() as $name => $contract) {
            $this->contracts[$contract['method'].' '.$contract['path']] = [$name, $contract];
        }
    }

    public function operation(Route $route, string $method): array
    {
        $target = $route->getControllerClass();
        $function = $route->getActionMethod() === $target ? '__invoke' : $route->getActionMethod();
        $controller = Str::kebab(Str::beforeLast(class_basename($target), 'Controller'));
        [$name, $contract] = $this->contracts[$method.' /'.$route->uri()] ??
            [$controller.'.'.Str::kebab($function).'.'.strtolower($method).'.'.substr(hash('sha256', $route->uri()), 0, 12), []];
        $fields = [];
        foreach ([...($contract['required'] ?? []), ...($contract['optional'] ?? [])] as $input) {
            $fields[$input['name']] = $input['location'] === 'body' ? 'W' : 'R';
        }
        foreach ($contract['returns']['fields'] ?? [] as $output) {
            $fields[$output['name']] = isset($fields[$output['name']]) && $fields[$output['name']] === 'W' ? 'RW' : 'R';
        }
        $reflection = new ReflectionMethod($target, $function);
        foreach ([$reflection, ...$reflection->getParameters()] as $member) {
            foreach ($member->getAttributes(FieldAccess::class) as $attribute) {
                $rule = $attribute->newInstance();
                $fields[$rule->field] = $rule->mode;
            }
        }

        return ['id' => 'com.epicnova.auth.'.$name, 'endpoint' => $method.' /'.$route->uri(),
            'controller' => class_basename($target).'@'.$function, 'fields' => $fields];
    }

    public function entries(): array
    {
        $entries = [];
        foreach (app('router')->getRoutes() as $route) {
            if (! str_starts_with($route->uri(), 'api/v1/') || ! $route->getControllerClass()) {
                continue;
            }
            foreach (array_diff($route->methods(), ['HEAD', 'OPTIONS']) as $method) {
                $entries[] = $this->operation($route, $method);
            }
        }

        return $entries;
    }

    public function permissions(): array
    {
        $permissions = [];
        foreach ($this->entries() as $entry) {
            $permissions[$entry['id'].'_X'] = 'Execute '.$entry['controller'];
            foreach ($entry['fields'] as $name => $mode) {
                $key = $entry['id'].'.'.$name;
                foreach (array_unique([$mode, ...str_split($mode)]) as $bits) {
                    $permissions[$key.'_'.$bits] = $entry['controller'].' · '.$name.' ('.$bits.')';
                }
            }
        }

        return $permissions;
    }
}
