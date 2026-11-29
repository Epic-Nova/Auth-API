<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Profile;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Str;

final class LoginProfileSelection
{
    public const string STEP = 'profile-selection';

    public const string FIELD = 'profile_id';

    /** @return array<string, mixed>|null */
    public function step(string $accountId): ?array
    {
        $options = $this->eligibleProfiles($accountId)
            ->orderBy('ProfileIdentifier')
            ->get(['ProfileIdentifier', 'ProfileNickname', 'ProfileName'])
            ->map(fn (Profile $profile): array => [
                'value' => $profile->getKey(),
                'label' => $this->displayName($profile),
            ])
            ->all();

        if ($options === []) {
            return null;
        }

        return [
            'id' => self::STEP,
            'type' => 'selection',
            'label_key' => 'auth.step.profile_selection.label',
            'fields' => [[
                'id' => self::FIELD,
                'type' => 'select',
                'label_key' => 'auth.field.profile.label',
                'required' => true,
                'masked' => false,
                'autocomplete' => 'off',
                'input_mode' => 'text',
                'validation' => ['min_length' => 26, 'max_length' => 26],
                'options' => $options,
            ]],
        ];
    }

    public function find(string $accountId, mixed $profileId): ?Profile
    {
        if (! is_string($profileId) || ! Str::isUlid($profileId)) {
            return null;
        }

        return $this->eligibleProfiles($accountId)->find($profileId);
    }

    public function hasEligibleProfiles(string $accountId): bool
    {
        return $this->eligibleProfiles($accountId)->exists();
    }

    public function displayName(Profile $profile): string
    {
        return trim($profile->ProfileNickname) ?: $profile->ProfileName;
    }

    /** @return Builder<Profile> */
    private function eligibleProfiles(string $accountId): Builder
    {
        return Profile::query()->where('AccountIdentifier', $accountId)->where('ProfileStatus', 'Active');
    }
}
