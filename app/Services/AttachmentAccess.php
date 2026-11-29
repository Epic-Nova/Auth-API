<?php

namespace App\Services;

use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\AttachmentTarget;
use App\Models\Authentication\IssuedToken;
use App\Models\Authentication\TemporarilyAttachedData;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;
use RuntimeException;

final class AttachmentAccess
{
    public function __construct(private BearerTokenService $tokens) {}

    public function caller(Request $request): array
    {
        $verified = $request->attributes->get('bearer_payload');
        if (is_array($verified)) {
            return $verified;
        }
        if ($request->bearerToken() !== null) {
            try {
                return $this->tokens->resolvePayloadFromBearer($request->bearerToken());
            } catch (RuntimeException) {
                abort(401, 'A valid session is required.');
            }
        }

        return [];
    }

    public function trusted(array $caller): bool
    {
        return ($caller['token_use'] ?? null) !== IssuedToken::WORKLOAD_USE
            && is_array($caller['Roles'] ?? null) && in_array('TrustedApplicationsOnly', $caller['Roles'], true);
    }

    public function canManage(array $caller): bool
    {
        return $this->trusted($caller) && is_array($caller['Permissions'] ?? null)
            && in_array('AttachableData.Manage', $caller['Permissions'], true);
    }

    public function definitions(array $caller, bool $metadata = false): Builder
    {
        $query = AttachableData::query()->generic();
        if ($metadata && $this->canManage($caller)) {
            return $query;
        }

        $query = $this->restrictDefinitions($query, $caller);
        if (! $this->canManage($caller)) {
            $query->where('AttachableForType', '!=', AttachmentTarget::Server->value);
        }

        return $query;
    }

    public function restrictDefinitions(Builder $query, array $caller): Builder
    {
        $access = ['PublicAvailable'];
        if ($caller !== []) {
            $access[] = 'NeedsAuthentication';
        }
        if ($this->trusted($caller)) {
            $access[] = 'TrustedApplicationsOnly';
        }

        return $query->generic()->whereIn('AccessType', $access);
    }

    public function allowExecute(Builder $query): Builder
    {
        return $query->where(function (Builder $rules): void {
            $rules->where(function (Builder $noVerification): void {
                $noVerification->where('AuthenticationType', 'NoAuthenticationNeeded')
                    ->where('MultiFactorAuthenticationType', 'NoMultiFactorAuthenticationNeeded');
            })->orWhere(function (Builder $otherStages): void {
                $otherStages->whereNotNull('AuthenticationAndOrApprovalOn')
                    ->where('AuthenticationAndOrApprovalOn', '!=', '')
                    ->where('AuthenticationAndOrApprovalOn', 'not like', '%Execute%');
            });
        });
    }

    public function allowChange(AttachableData $definition, string $action): bool
    {
        return in_array($definition->AccessType, ['PublicAvailable', 'NeedsAuthentication', 'TrustedApplicationsOnly'], true)
            && in_array('InSettings', explode(',', (string) $definition->AttachmentPossibility), true)
            && ! $this->requiresVerification($definition, $action);
    }

    public function validateValue(AttachableData $definition, array $identity, string $field, string $value, ?string $existingId = null): void
    {
        $characters = mb_str_split($value);
        $max = max(0, (int) ($definition->MaxAllowedCharacters ?? 128));
        $valid = count($characters) <= $max;
        if ($valid && $definition->bUseSafeList) {
            $list = explode(',', (string) $definition->SafeList);
            $valid = $definition->bInvertSafeList
                ? array_intersect($characters, $list) === []
                : array_diff($characters, $list) === [];
        }
        if ($valid) {
            $match = (string) $definition->ValueMatch;
            $valid = match ($definition->ValueMatchType) {
                'NoMatchType' => true,
                'Contains' => $match !== '' && str_contains($value, $match),
                'StartsWith' => $match !== '' && str_starts_with($value, $match),
                'EndsWith' => $match !== '' && str_ends_with($value, $match),
                'RegExp' => $this->matchesPattern($match, $value),
                default => false,
            };
        }
        if ($valid && $definition->bIsUnique) {
            $sameType = fn (Builder $query) => $query->where('AttachedDataType', $identity['AttachedDataType'])
                ->where('AttachedOn', $identity['AttachedOn']);
            $retained = $sameType(AttachedData::query())->where('AttachedData', $value)
                ->where('AttachedOnIdentifier', '!=', $identity['AttachedOnIdentifier'])->exists();
            $staged = $sameType(TemporarilyAttachedData::query())->where('TemporarilyAttachedData', $value)
                ->where(fn (Builder $query) => $query->whereNull('ExpiresAt')->orWhere('ExpiresAt', '>', now()))
                ->where('AttachedOnIdentifier', '!=', $identity['AttachedOnIdentifier'])->exists();
            $valid = ! $retained && ! $staged;
        }
        if ($valid && $field === 'TemporarilyAttachedData' && $definition->bCanHaveMultiple === false) {
            $valid = ! TemporarilyAttachedData::query()->where($identity)
                ->where(fn (Builder $query) => $query->whereNull('ExpiresAt')->orWhere('ExpiresAt', '>', now()))
                ->when($existingId !== null, fn (Builder $query) => $query->whereKeyNot($existingId))->exists();
        }

        if (! $valid) {
            throw ValidationException::withMessages([$field => 'The value violates this attachment definition.']);
        }
    }

    public function restrictTarget(Builder $query, AttachmentTarget $target, array $caller): Builder
    {
        if ($this->canManage($caller)) {
            return $query;
        }

        $account = $this->accountIdentifier($caller);

        return $query->whereHas('attachableData', function (Builder $definition) use ($target, $caller, $account): void {
            $this->restrictDefinitions($definition, $caller);
            if ($account === null || $target === AttachmentTarget::AuthenticationProvider) {
                $definition->where('AccessType', 'PublicAvailable');
            }
        })->when($account !== null && $target !== AttachmentTarget::AuthenticationProvider,
            function (Builder $attachments) use ($target, $account): void {
                $attachments->where(function (Builder $query) use ($target, $account): void {
                    $query->whereHas('attachableData', fn (Builder $definition) => $definition->where('AccessType', 'PublicAvailable'))
                        ->orWhereIn('AttachedOnIdentifier', match ($target) {
                            AttachmentTarget::Account => [$account],
                            AttachmentTarget::Profile => $target->authQuery()->where('AccountIdentifier', $account)->select('ProfileIdentifier'),
                            AttachmentTarget::Authenticatable, AttachmentTarget::Server => $target->authQuery()
                                ->where(fn (Builder $identities) => $identities->whereKey($account)->orWhere('ApplicationOwnerAccountIdentifier', $account))
                                ->select('AuthenticatableIdentifier'),
                        });
                });
            });
    }

    private function accountIdentifier(array $caller): ?string
    {
        $subjects = $caller['sub'] ?? null;
        if (! is_array($subjects)) {
            return null;
        }
        foreach ($subjects as $subject) {
            if (is_string($subject) && str_starts_with($subject, 'account_id:')) {
                $id = substr($subject, 11);
                if (in_array('authenticatable_id:'.$id, $subjects, true)) {
                    return $id;
                }
            }
        }

        return null;
    }

    private function requiresVerification(AttachableData $definition, string $action): bool
    {
        $stages = array_filter(explode(',', (string) $definition->AuthenticationAndOrApprovalOn));
        $verification = $definition->AuthenticationType !== 'NoAuthenticationNeeded'
            || $definition->MultiFactorAuthenticationType !== 'NoMultiFactorAuthenticationNeeded';

        return $verification && ($stages === [] || in_array($action, $stages, true));
    }

    private function matchesPattern(string $pattern, string $value): bool
    {
        if ($pattern === '' || strlen($pattern) > 255) {
            return false;
        }
        foreach (['~', '#', '%', '!'] as $delimiter) {
            if (! str_contains($pattern, $delimiter)) {
                return @preg_match($delimiter.'(*LIMIT_MATCH=10000)(*LIMIT_DEPTH=100)(?:'.$pattern.')'.$delimiter.'u', $value) === 1;
            }
        }

        return false;
    }
}
