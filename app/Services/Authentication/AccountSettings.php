<?php

namespace App\Services\Authentication;

use App\Models\Authentication\Account;
use App\Models\Authentication\AttachableData;
use App\Models\Authentication\AttachedData;
use App\Models\Authentication\AttachmentTarget;
use App\Services\AttachmentAccess;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;

final class AccountSettings
{
    public function __construct(private AttachmentAccess $access, private AccountTotpEnrollment $providers) {}

    public function summary(Account $account): array
    {
        $definitions = $this->definitions()->orderBy('AttachableDataCategory')->orderBy('AttachableDataName')->get();
        $values = $account->attachedData()->whereIn('AttachedDataType', $definitions->modelKeys())->get()->keyBy('AttachedDataType');
        $sections = [];

        foreach ($definitions as $definition) {
            $category = trim((string) $definition->AttachableDataCategory);
            $category = $category === '' ? 'General' : $category;
            $categoryId = $this->identifier($category);
            $sections[$categoryId] ??= ['id' => $categoryId, 'label' => $category, 'fields' => []];
            $value = $values->get($definition->getKey());
            $sections[$categoryId]['fields'][] = [
                'id' => $this->identifier($definition->getKey()),
                'label' => Str::headline(Str::afterLast($definition->getKey(), '.') ?: $definition->getKey()),
                'description' => $definition->AttachableDataDescription,
                'values' => $value === null ? [] : [['id' => $value->getKey(), 'value' => $value->AttachedData]],
                'canAdd' => $value === null && $this->access->allowChange($definition, 'Create'),
                'canUpdate' => $this->access->allowChange($definition, 'Update'),
                'canRemove' => $this->access->allowChange($definition, 'Delete'),
                'maxLength' => max(1, min(65535, (int) $definition->MaxAllowedCharacters)),
                'multiple' => false,
            ];
        }

        return ['version' => 1, 'sections' => array_values($sections), 'providers' => $this->providers->list($account)];
    }

    public function change(Account $account, string $field, string $action, ?string $row = null, ?string $value = null): void
    {
        DB::connection('AuthConnection')->transaction(function () use ($account, $field, $action, $row, $value): void {
            $definition = $this->definitions()->lockForUpdate()->findOrFail($this->definitionName($field));
            abort_unless($this->identifier($definition->getKey()) === $field, 404);
            abort_unless($this->access->allowChange($definition, $action), 403, 'This setting requires an additional verification workflow.');
            Account::query()->whereNull('ClosedAt')->lockForUpdate()->findOrFail($account->getKey());

            $identity = ['AttachedOn' => 'Account', 'AttachedOnIdentifier' => $account->getKey(), 'AttachedDataType' => $definition->getKey()];
            $values = AttachedData::query()->where($identity);
            if ($action === 'Create') {
                if ($values->exists()) {
                    throw ValidationException::withMessages(['value' => 'This setting already has a value.']);
                }

                $this->access->validateValue($definition, $identity, 'value', $value);
                AttachedData::query()->create($identity + ['AttachedData' => $value]);

                return;
            }

            $attached = $values->lockForUpdate()->findOrFail($row);
            if ($action === 'Delete') {
                $attached->delete();

                return;
            }

            $this->access->validateValue($definition, $identity, 'value', $value);
            $attached->update(['AttachedData' => $value]);
        }, 3);
    }

    private function definitions(): Builder
    {
        return $this->access->allowExecute($this->access->restrictDefinitions(AttachableData::query(), ['session' => true]))
            ->forTarget(AttachmentTarget::Account)
            ->where(fn (Builder $placement) => $placement->where('AttachmentPossibility', 'InSettings')
                ->orWhere('AttachmentPossibility', 'like', 'InSettings,%')
                ->orWhere('AttachmentPossibility', 'like', '%,InSettings,%')
                ->orWhere('AttachmentPossibility', 'like', '%,InSettings'));
    }

    private function identifier(string $name): string
    {
        return preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/', $name) === 1 ? $name : '_'.hash('sha256', $name);
    }

    private function definitionName(string $identifier): string
    {
        if (! str_starts_with($identifier, '_')) {
            return $identifier;
        }

        $name = $this->definitions()->pluck('AttachableDataName')->first(fn (string $value): bool => $this->identifier($value) === $identifier);
        abort_unless(is_string($name), 404);

        return $name;
    }
}
