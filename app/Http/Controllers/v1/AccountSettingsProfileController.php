<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Http\Requests\v1\AccountSettingsProfileRequest;
use App\Models\Authentication\Account;
use App\Models\Authentication\Profile;
use Closure;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Str;

final class AccountSettingsProfileController extends Controller
{
    public function index(AccountSettingsProfileRequest $request): JsonResponse
    {
        $profiles = $this->profiles($request->settingsAccount())
            ->orderBy('ProfileIdentifier')
            ->get(['ProfileIdentifier', 'ProfileName', 'ProfileHashtagIdentifier', 'ProfileNickname', 'ProfileStatus', 'bIsProfileDeletable'])
            ->map(fn (Profile $profile): array => $this->summary($profile));

        return response()->json(['profiles' => $profiles, 'canCreate' => true]);
    }

    public function store(AccountSettingsProfileRequest $request): JsonResponse
    {
        $fields = $request->validated();

        return $this->mutate($request->settingsAccount(), function (Account $account) use ($fields): JsonResponse {
            $profile = Profile::query()->create([
                'ProfileIdentifier' => (string) Str::ulid(),
                'AccountIdentifier' => $account->getKey(),
                'ProfileName' => $fields['name'],
                'ProfileHashtagIdentifier' => $fields['hashtag'],
                'ProfileNickname' => $fields['displayName'] ?? $fields['name'],
                'bIsProfilePublic' => false,
                'bIsProfileSearchable' => false,
                'bIsProfileVerified' => false,
                'bIsProfileDeletable' => true,
            ]);

            return response()->json(['profile' => $this->summary($profile->refresh())], 201);
        });
    }

    public function update(AccountSettingsProfileRequest $request, string $profileId): JsonResponse
    {
        $fields = $request->validated();

        return $this->mutate($request->settingsAccount(), function (Account $account) use ($profileId, $fields): JsonResponse {
            $profile = $this->profiles($account)->lockForUpdate()->findOrFail($profileId);
            $profile->update([
                'ProfileName' => $fields['name'] ?? $profile->ProfileName,
                'ProfileHashtagIdentifier' => $fields['hashtag'] ?? $profile->ProfileHashtagIdentifier,
                'ProfileNickname' => $fields['displayName'] ?? $profile->ProfileNickname,
            ]);

            return response()->json(['profile' => $this->summary($profile)]);
        });
    }

    public function destroy(AccountSettingsProfileRequest $request, string $profileId): JsonResponse
    {
        return $this->mutate($request->settingsAccount(), function (Account $account) use ($profileId): JsonResponse {
            $profile = $this->profiles($account)->lockForUpdate()->findOrFail($profileId);
            abort_unless($profile->bIsProfileDeletable, 403, 'This profile cannot be removed.');
            $profile->delete();

            return response()->json(['removed' => true]);
        });
    }

    /** @return Builder<Profile> */
    private function profiles(Account $account): Builder
    {
        return Profile::query()->where('AccountIdentifier', $account->getKey());
    }

    /** @param Closure(Account): JsonResponse $callback */
    private function mutate(Account $account, Closure $callback): JsonResponse
    {
        return $account->getConnection()->transaction(function () use ($account, $callback): JsonResponse {
            $active = Account::query()->whereNull('ClosedAt')->lockForUpdate()->find($account->getKey(), ['AccountIdentifier']);
            abort_if($active === null, 401, 'A current account settings session is required.');

            return $callback($active);
        });
    }

    /** @return array{id:string,name:string,hashtag:string,displayName:string,status:string,canUpdate:bool,canDelete:bool} */
    private function summary(Profile $profile): array
    {
        return [
            'id' => $profile->getKey(),
            'name' => $profile->ProfileName,
            'hashtag' => $profile->ProfileHashtagIdentifier,
            'displayName' => trim($profile->ProfileNickname) ?: $profile->ProfileName,
            'status' => $profile->ProfileStatus,
            'canUpdate' => true,
            'canDelete' => $profile->bIsProfileDeletable,
        ];
    }
}
