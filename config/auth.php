<?php

use App\Models\Authentication\Account;
use App\Models\User;

$signingKeyFile = env('INFRA_AUTH_JWK_FILE');
$signingKey = array_filter([
    'kty' => 'RSA',
    'alg' => 'PS512',
    'use' => 'sig',
    'kid' => env('JWT_KID'),
    'n' => env('JWT_N'),
    'e' => env('JWT_E'),
    'd' => env('JWT_D'),
    'p' => env('JWT_P'),
    'q' => env('JWT_Q'),
    'dp' => env('JWT_DP'),
    'dq' => env('JWT_DQ'),
    'qi' => env('JWT_QI'),
], static fn (mixed $value): bool => is_string($value) && $value !== '');

if (is_string($signingKeyFile) && $signingKeyFile !== '') {
    $encodedKey = is_file($signingKeyFile) ? @file_get_contents($signingKeyFile, length: 16_385) : false;
    if ($encodedKey === false || strlen($encodedKey) > 16_384) {
        throw new RuntimeException('The Auth API signing file is unavailable.');
    }

    try {
        $signingKey = json_decode($encodedKey, true, 8, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        throw new RuntimeException('The Auth API signing file is invalid.');
    }

    if (! is_array($signingKey) || ($signingKey['kty'] ?? null) !== 'RSA' || ($signingKey['alg'] ?? null) !== 'PS512') {
        throw new RuntimeException('The Auth API signing file must contain an RSA PS512 JWK.');
    }
}

return [

    /*
    |--------------------------------------------------------------------------
    | Authentication Defaults
    |--------------------------------------------------------------------------
    |
    | This option defines the default authentication "guard" and password
    | reset "broker" for your application. You may change these values
    | as required, but they're a perfect start for most applications.
    |
    */

    'defaults' => [
        'guard' => env('AUTH_GUARD', 'web'),
        'passwords' => env('AUTH_PASSWORD_BROKER', 'users'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Authentication Guards
    |--------------------------------------------------------------------------
    |
    | Next, you may define every authentication guard for your application.
    | Of course, a great default configuration has been defined for you
    | which utilizes session storage plus the Eloquent user provider.
    |
    | All authentication guards have a user provider, which defines how the
    | users are actually retrieved out of your database or other storage
    | system used by the application. Typically, Eloquent is utilized.
    |
    | Supported: "session"
    |
    */

    'guards' => [
        'api' => [
            'driver' => 'jwt',
            'provider' => 'NovaUserProvider',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | User Providers
    |--------------------------------------------------------------------------
    |
    | All authentication guards have a user provider, which defines how the
    | users are actually retrieved out of your database or other storage
    | system used by the application. Typically, Eloquent is utilized.
    |
    | If you have multiple user tables or models you may configure multiple
    | providers to represent the model / table. These providers may then
    | be assigned to any extra authentication guards you have defined.
    |
    | Supported: "database", "eloquent"
    |
    */

    'providers' => [
        'users' => [
            'driver' => 'eloquent',
            'model' => env('AUTH_MODEL', User::class),
        ],

        'NovaProvider' => [
            'driver' => 'NovaProvider',
            'model' => Account::class,
        ],
        // 'users' => [
        //     'driver' => 'database',
        //     'table' => 'users',
        // ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Resetting Passwords
    |--------------------------------------------------------------------------
    |
    | These configuration options specify the behavior of Laravel's password
    | reset functionality, including the table utilized for token storage
    | and the user provider that is invoked to actually retrieve users.
    |
    | The expiry time is the number of minutes that each reset token will be
    | considered valid. This security feature keeps tokens short-lived so
    | they have less time to be guessed. You may change this as needed.
    |
    | The throttle setting is the number of seconds a user must wait before
    | generating more password reset tokens. This prevents the user from
    | quickly generating a very large amount of password reset tokens.
    |
    */

    'passwords' => [
        'users' => [
            'provider' => 'users',
            'table' => env('AUTH_PASSWORD_RESET_TOKEN_TABLE', 'password_reset_tokens'),
            'expire' => 60,
            'throttle' => 60,
        ],

        'Clients' => [
            'provider' => 'NovaProvider',
            'table' => 'PasswordResets',
            'expire' => 60,
            'throttle' => 60,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Password Confirmation Timeout
    |--------------------------------------------------------------------------
    |
    | Here you may define the number of seconds before a password confirmation
    | window expires and users are asked to re-enter their password via the
    | confirmation screen. By default, the timeout lasts for three hours.
    |
    */

    'password_timeout' => env('AUTH_PASSWORD_TIMEOUT', 10800),

    'jwt' => [
        'issuer' => env('JWT_ISSUER', 'auth.epicnova.net'),
        'leeway' => 0,
        'access_ttl' => env('AUTH_JWT_ACCESS_TTL', 3600),
        'refresh_ttl' => env('AUTH_JWT_REFRESH_TTL', 86400),
        'workload_ttl' => env('AUTH_JWT_WORKLOAD_TTL', 2592000),
    ],

    'jwk' => $signingKey,

];
