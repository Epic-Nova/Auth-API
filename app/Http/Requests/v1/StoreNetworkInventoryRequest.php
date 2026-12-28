<?php

namespace App\Http\Requests\v1;

use App\Services\NetworkApplicationOwnership;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;

final class StoreNetworkInventoryRequest extends FormRequest
{
    public function authorize(NetworkApplicationOwnership $ownership): bool
    {
        $payload = $this->attributes->get('bearer_payload');
        $actor = is_array($payload) ? $ownership->verifiedPlatformAdmin($payload) : null;
        if ($actor === null) {
            return false;
        }
        $this->attributes->set('inventory_actor', $actor->getKey());
        abort_if(strlen($this->getContent()) > 262144, 413);

        return true;
    }

    /** @return array<string, array<int, mixed>> */
    public function rules(): array
    {
        $label = ['required', 'string', 'regex:/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/'];
        $number = ['required', 'integer:strict', 'between:1,4094'];

        return [
            'expected_revision' => ['required', 'integer:strict', 'min:0'],
            'inventory' => ['required', 'array:sites,networks,hosts,interfaces,services', 'required_array_keys:sites,networks,hosts,interfaces,services'],
            'inventory.sites' => ['present', 'list', 'max:64'],
            'inventory.sites.*' => [...$label, 'distinct:strict'],
            'inventory.networks' => ['present', 'list', 'max:256'],
            'inventory.networks.*' => ['array:id,site,vrf,vlan,prefix'],
            'inventory.networks.*.id' => [...$label, 'distinct:strict'],
            'inventory.networks.*.site' => $label,
            'inventory.networks.*.vrf' => $label,
            'inventory.networks.*.vlan' => $number,
            'inventory.networks.*.prefix' => ['required', 'string', 'max:50'],
            'inventory.hosts' => ['present', 'list', 'max:256'],
            'inventory.hosts.*' => ['array:id,site,role'],
            'inventory.hosts.*.id' => [...$label, 'distinct:strict'],
            'inventory.hosts.*.site' => $label,
            'inventory.hosts.*.role' => $label,
            'inventory.interfaces' => ['present', 'list', 'max:512'],
            'inventory.interfaces.*' => ['array:id,host_id,network,ip,mac'],
            'inventory.interfaces.*.id' => [...$label, 'distinct:strict'],
            'inventory.interfaces.*.host_id' => $label,
            'inventory.interfaces.*.network' => $label,
            'inventory.interfaces.*.ip' => ['required', 'ip'],
            'inventory.interfaces.*.mac' => ['sometimes', 'mac_address'],
            'inventory.services' => ['present', 'list', 'max:128'],
            'inventory.services.*' => ['array:service,id,interface,environment,deployment,application_id,tcp,udp,local'],
            'inventory.services.*.service' => $label,
            'inventory.services.*.id' => $label,
            'inventory.services.*.interface' => $label,
            'inventory.services.*.environment' => ['required', Rule::in(['development', 'staging', 'production'])],
            'inventory.services.*.deployment' => ['required', Rule::in(['testing', 'alpha', 'beta', 'release'])],
            'inventory.services.*.application_id' => ['required', 'uuid'],
            'inventory.services.*.tcp' => ['present', 'list', 'max:32'],
            'inventory.services.*.udp' => ['present', 'list', 'max:32'],
            'inventory.services.*.tcp.*' => ['integer:strict', 'between:1,65535'],
            'inventory.services.*.udp.*' => ['integer:strict', 'between:1,65535'],
            'inventory.services.*.local' => ['required', 'boolean:strict'],
        ];
    }
}
