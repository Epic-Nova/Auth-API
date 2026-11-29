<?php

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;

it('refuses legacy local bypass requests when the old development flag is enabled', function () {
    config(['keyforge.local_login_bypass' => true]);
    Http::fake();

    $this->postJson('/api/v1/authentication/login', [
        'authenticatable_identifier' => (string) Str::uuid(),
        'provider_identifier' => 'com.epicnova.authentication_provider.local-bypass',
        'login_bypass' => true,
        'input' => 'test fixture',
    ])->assertForbidden();

    Http::assertNothingSent();
});
