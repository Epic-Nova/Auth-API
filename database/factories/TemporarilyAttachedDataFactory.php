<?php

namespace Database\Factories;

use App\Models\Authentication\AttachmentTarget;
use App\Models\Authentication\Authenticatable;
use App\Models\Authentication\Server;
use App\Models\Authentication\TemporarilyAttachedData;
use Illuminate\Database\Eloquent\Factories\Factory;

/**
 * @extends Factory<TemporarilyAttachedData>
 */
class TemporarilyAttachedDataFactory extends Factory
{
    protected $model = TemporarilyAttachedData::class;

    /**
     * Define the model's default state.
     *
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'AttachedOnIdentifier' => fn (): string => Authenticatable::query()->create([
                'AuthenticatableIdentifier' => fake()->uuid(),
                'AuthenticatableType' => 'Account',
            ])->getKey(),
            'AttachedOn' => AttachmentTarget::Authenticatable->value,
            'AttachedDataType' => AttachableDataFactory::new(),
            'TemporarilyAttachedData' => fake()->word(),
        ];
    }

    public function forServer(Server $server): static
    {
        return $this->state([
            'AttachedOnIdentifier' => $server->getKey(),
            'AttachedOn' => AttachmentTarget::Server->value,
            'AttachedDataType' => AttachableDataFactory::new()->forServer(),
        ]);
    }
}
