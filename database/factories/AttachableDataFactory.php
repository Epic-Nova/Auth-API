<?php

namespace Database\Factories;

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachmentTarget;
use Illuminate\Database\Eloquent\Factories\Factory;

/**
 * @extends Factory<AttachableData>
 */
class AttachableDataFactory extends Factory
{
    protected $model = AttachableData::class;

    /**
     * Define the model's default state.
     *
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'AttachableDataName' => 'metadata-'.fake()->uuid(),
            'AttachableForType' => AttachmentTarget::Authenticatable->value,
        ];
    }

    public function forServer(): static
    {
        return $this->state(['AttachableForType' => AttachmentTarget::Server->value]);
    }
}
