<?php

namespace Database\Seeders;

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachmentTarget;
use Illuminate\Database\Seeder;

class AttachableDataSeeder extends Seeder
{
    public function run(): void
    {
        $fields = [
            'first-name' => ['Given name', 100],
            'last-name' => ['Surname', 100],
            'address-line-1' => ['Street address', 160],
            'address-line-2' => ['Unit, building, or additional address information', 160],
            'city' => ['City or locality', 100],
            'region' => ['State, province, or region', 100],
            'postal-code' => ['Postal code', 32],
            'country' => ['Country', 100],
        ];
        $defaults = [
            'AttachableDataCategory' => 'Billing Address',
            'AttachableForType' => AttachmentTarget::Account->value,
            'AccessType' => 'NeedsAuthentication',
            'AttachmentPossibility' => 'InSettings',
            'bCanHaveMultiple' => false,
        ];
        $definitions = [];
        foreach ($fields as $field => [$description, $length]) {
            $definitions[] = [
                'AttachableDataName' => 'auth.billing-address.'.$field,
                'AttachableDataDescription' => $description,
                'MaxAllowedCharacters' => $length,
                ...$defaults,
            ];
        }

        $catalog = AttachableData::query()->toBase();
        $catalog->insertOrIgnore($definitions);
        // Upgrade legacy public billing fields without relaxing stricter operator policies.
        $catalog->whereIn('AttachableDataName', array_column($definitions, 'AttachableDataName'))
            ->where('AccessType', 'PublicAvailable')->update($defaults);
    }
}
