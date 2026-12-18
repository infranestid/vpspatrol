<?php

namespace App\Http\Requests\Api;

use Illuminate\Foundation\Http\FormRequest;

class IngestRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return [
            'hostname' => ['required', 'string', 'max:255'],
            'os_distro' => ['required', 'string', 'max:64'],
            'os_version' => ['required', 'string', 'max:64'],
            'kernel_version' => ['required', 'string', 'max:128'],
            'architecture' => ['nullable', 'string', 'max:32'],
            'package_manager' => ['nullable', 'string', 'in:dpkg,rpm,apk'],
            'ip_address' => ['nullable', 'ip'],
            'metadata' => ['nullable', 'array'],

            'hygiene' => ['nullable', 'array'],
            'hygiene.reboot_required' => ['nullable', 'boolean'],
            'hygiene.firewall_active' => ['nullable', 'boolean'],
            'hygiene.firewall_tool' => ['nullable', 'string', 'max:32'],
            'hygiene.ssh_root_login' => ['nullable', 'string', 'max:32'],
            'hygiene.ssh_password_auth' => ['nullable', 'string', 'max:16'],

            'packages' => ['required', 'array', 'min:1', 'max:25000'],
            'packages.*.name' => ['required', 'string', 'max:255'],
            'packages.*.version' => ['required', 'string', 'max:128'],
            'packages.*.architecture' => ['nullable', 'string', 'max:32'],
            'packages.*.source_package' => ['nullable', 'string', 'max:255'],
        ];
    }

    public function messages(): array
    {
        return [
            'packages.required' => 'The package inventory array is required.',
            'packages.min' => 'At least one installed package must be reported.',
        ];
    }
}
