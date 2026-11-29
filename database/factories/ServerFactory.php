<?php

namespace Database\Factories;

use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\Server;
use Illuminate\Database\Eloquent\Factories\Factory;
use RuntimeException;

/** @extends Factory<Server> */
class ServerFactory extends Factory
{
    protected $model = Server::class;

    /** @return array<string, mixed> */
    public function definition(): array
    {
        return [
            'ServerAuthenticatableIdentifier' => fn (): string => Authenticatable::query()->create([
                'AuthenticatableIdentifier' => fake()->uuid(),
                'AuthenticatableType' => 'Application',
            ])->getKey(),
            'ShardIdentifier' => 'server-'.fake()->uuid(),
            'ShardPublicKey' => function (): string {
                $key = openssl_pkey_new([
                    'private_key_bits' => 2048,
                    'private_key_type' => OPENSSL_KEYTYPE_RSA,
                ]);
                $details = $key === false ? false : openssl_pkey_get_details($key);

                if ($details === false) {
                    throw new RuntimeException('Could not generate a server public key for tests.');
                }

                return $details['key'];
            },
        ];
    }
}
