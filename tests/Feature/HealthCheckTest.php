<?php

test('the auth api leaves public status reporting to celestia', function (string $path): void {
    $this->getJson($path)->assertNotFound();
})->with(['/api', '/api/health']);

test('the framework readiness endpoint remains registered', function (): void {
    $route = app('router')->getRoutes()->match(\Illuminate\Http\Request::create('/up'));

    expect($route->uri())->toBe('up');
});
