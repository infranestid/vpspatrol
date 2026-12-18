<?php

namespace App\Http\Controllers;

use App\Models\AlertChannel;
use App\Models\AuditLog;
use App\Services\AlertDispatcherService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

class AlertChannelController extends Controller
{
    public function index(): Response
    {
        $channels = AlertChannel::latest()->get()->map(fn (AlertChannel $c): array => [
            'id' => $c->id,
            'name' => $c->name,
            'type' => $c->type,
            'masked_target' => $c->maskedTarget(),
            'min_severity' => $c->min_severity,
            'notify_on_kev' => $c->notify_on_kev,
            'environment_filter' => $c->environment_filter,
            'tag_filter' => $c->tag_filter,
            'is_active' => $c->is_active,
            'last_sent_at' => $c->last_sent_at?->toIso8601String(),
            'last_error' => $c->last_error,
        ]);

        return Inertia::render('Alerts/Index', [
            'channels' => $channels,
        ]);
    }

    public function store(Request $request): RedirectResponse
    {
        $type = $request->string('type')->toString();

        $rules = [
            'name' => ['required', 'string', 'max:120'],
            'type' => ['required', 'in:telegram,discord,webhook'],
            'min_severity' => ['required', 'in:kev_only,critical,high'],
            'notify_on_kev' => ['boolean'],
            'environment_filter' => ['nullable', 'in:production,staging,development,testing'],
            'tag_filter' => ['nullable', 'string', 'max:40'],
        ];

        if ($type === AlertChannel::TYPE_TELEGRAM) {
            $rules['bot_token'] = ['required', 'string', 'max:255'];
            $rules['chat_id'] = ['required', 'string', 'max:64'];
            $rules['thread_id'] = ['nullable', 'integer', 'min:1'];
        } else {
            $rules['webhook_url'] = ['required', 'url', 'max:500'];
        }

        $validated = $request->validate($rules);

        $config = $type === AlertChannel::TYPE_TELEGRAM
            ? [
                'bot_token' => trim($validated['bot_token']),
                'chat_id' => trim($validated['chat_id']),
                'thread_id' => $validated['thread_id'] ?? null,
            ]
            : [
                'webhook_url' => trim($validated['webhook_url']),
            ];

        $channel = AlertChannel::create([
            'name' => trim($validated['name']),
            'type' => $validated['type'],
            'config' => $config,
            'min_severity' => $validated['min_severity'],
            'notify_on_kev' => (bool) ($validated['notify_on_kev'] ?? true),
            'environment_filter' => ! empty($validated['environment_filter']) ? $validated['environment_filter'] : null,
            'tag_filter' => ! empty($validated['tag_filter']) ? strtolower(trim($validated['tag_filter'])) : null,
            'is_active' => true,
        ]);
        AuditLog::record('alert.created', 'alert_channel', $channel->name, [
            'type' => $channel->type,
            'min_severity' => $channel->min_severity,
        ]);

        return back()->with('success', "Alert channel '{$channel->name}' added.");
    }

    public function toggle(AlertChannel $alertChannel): RedirectResponse
    {
        $alertChannel->update([
            'is_active' => ! $alertChannel->is_active,
        ]);

        $state = $alertChannel->is_active ? 'enabled' : 'paused';

        return back()->with('success', "Alert channel '{$alertChannel->name}' {$state}.");
    }

    public function test(AlertChannel $alertChannel, AlertDispatcherService $dispatcher): RedirectResponse
    {
        $result = $dispatcher->sendTestAlert($alertChannel);

        return back()->with(
            $result['ok'] ? 'success' : 'error',
            $result['message']
        );
    }

    public function destroy(AlertChannel $alertChannel): RedirectResponse
    {
        $name = $alertChannel->name;
        $alertChannel->delete();
        AuditLog::record('alert.deleted', 'alert_channel', $name);

        return back()->with('success', "Alert channel '{$name}' deleted.");
    }
}
