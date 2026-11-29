<?php

namespace Database\Factories;

use App\Models\Authentication\AuthenticationProvider;
use Illuminate\Database\Eloquent\Factories\Factory;

/**
 * @extends Factory<AuthenticationProvider>
 */
class AuthenticationProviderFactory extends Factory
{
    protected $model = AuthenticationProvider::class;

    /**
     * Define the model's default state.
     *
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            //
        ];
    }
}
