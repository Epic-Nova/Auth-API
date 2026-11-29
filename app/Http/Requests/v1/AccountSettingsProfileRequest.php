<?php

namespace App\Http\Requests\v1;

use App\Models\Authentication\Account;
use Illuminate\Foundation\Http\Attributes\FailOnUnknownFields;
use Illuminate\Foundation\Http\FormRequest;

#[FailOnUnknownFields]
final class AccountSettingsProfileRequest extends FormRequest
{
    public function authorize(): bool
    {
        $this->settingsAccount();

        return true;
    }

    public function validationData(): array
    {
        return $this->isJson() ? $this->json()->all() : $this->request->all();
    }

    /** @return array<string, list<string>> */
    public function rules(): array
    {
        if (! $this->isMethod('POST') && ! $this->isMethod('PATCH')) {
            return [];
        }

        $requiredOnCreate = $this->isMethod('POST') ? ['required'] : ['sometimes', 'required'];

        return [
            'name' => [...$requiredOnCreate, 'string', 'max:32'],
            'hashtag' => [...$requiredOnCreate, 'string', 'regex:/\A[A-Za-z0-9]{4}\z/'],
            'displayName' => ['sometimes', 'required', 'string', 'max:64'],
        ];
    }

    public function settingsAccount(): Account
    {
        $account = $this->attributes->get('account_settings_session')['account'] ?? null;
        abort_unless($account instanceof Account, 401, 'A current account settings session is required.');

        return $account;
    }
}
