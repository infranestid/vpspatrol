import * as React from 'react';
import { Head, router, useForm } from '@inertiajs/react';
import {
    AlertTriangle,
    BellRing,
    MessageSquare,
    Pause,
    Play,
    Plus,
    Send,
    Trash2,
    Webhook,
} from 'lucide-react';
import { AppLayout } from '@/Layouts/AppLayout';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { formatRelativeTime } from '@/lib/utils';

interface AlertChannelItem {
    id: number;
    name: string;
    type: 'telegram' | 'discord' | 'webhook' | string;
    masked_target: string;
    min_severity: 'kev_only' | 'critical' | 'high' | string;
    notify_on_kev: boolean;
    environment_filter?: string | null;
    tag_filter?: string | null;
    is_active: boolean;
    last_sent_at: string | null;
    last_error: string | null;
}

interface AlertsIndexProps {
    channels: AlertChannelItem[];
}

export default function AlertsIndex({ channels }: AlertsIndexProps) {
    const [testingId, setTestingId] = React.useState<number | null>(null);

    const { data, setData, post, processing, errors, reset } = useForm({
        name: '',
        type: 'telegram' as 'telegram' | 'discord' | 'webhook',
        min_severity: 'critical' as 'kev_only' | 'critical' | 'high',
        notify_on_kev: true,
        environment_filter: '',
        tag_filter: '',
        bot_token: '',
        chat_id: '',
        thread_id: '',
        webhook_url: '',
    });

    const handleCreate = (e: React.FormEvent) => {
        e.preventDefault();
        post('/alerts', {
            preserveScroll: true,
            onSuccess: () => {
                reset('name', 'bot_token', 'chat_id', 'thread_id', 'webhook_url', 'environment_filter', 'tag_filter');
            },
        });
    };

    const handleTest = (channel: AlertChannelItem) => {
        setTestingId(channel.id);
        router.post(
            `/alerts/${channel.id}/test`,
            {},
            {
                preserveScroll: true,
                onFinish: () => setTestingId(null),
            }
        );
    };

    const handleToggle = (channel: AlertChannelItem) => {
        router.patch(`/alerts/${channel.id}/toggle`, {}, { preserveScroll: true });
    };

    const handleDelete = (channel: AlertChannelItem) => {
        if (!window.confirm(`Delete alert channel "${channel.name}"?`)) return;
        router.delete(`/alerts/${channel.id}`, { preserveScroll: true });
    };

    const severityLabel = (sev: string) => {
        if (sev === 'kev_only') return 'KEV Only';
        if (sev === 'critical') return 'Critical + KEV';
        return 'High + Critical + KEV';
    };

    return (
        <AppLayout>
            <Head title="Alerting & Integrations" />

            <div className="space-y-6">
                <div>
                    <h1 className="text-2xl font-bold tracking-tight text-white">
                        Alerting &amp; Integrations
                    </h1>
                    <p className="mt-1 text-sm text-slate-400">
                        Kirim notifikasi digest anti-spam otomatis ke Telegram (Personal / Group),
                        Discord Channel, atau Webhook saat ditemukan CVE kritis / Exploited (KEV)
                        baru.
                    </p>
                </div>

                <div className="grid gap-6 lg:grid-cols-12">
                    {/* Add Channel Form */}
                    <Card className="lg:col-span-5">
                        <CardHeader className="border-b border-slate-800/80">
                            <CardTitle className="flex items-center gap-2">
                                <Plus className="h-4 w-4 text-cyan-400" />
                                Add Alert Channel
                            </CardTitle>
                            <CardDescription>
                                Token &amp; Webhook URL disimpan dalam bentuk terenkripsi di
                                database.
                            </CardDescription>
                        </CardHeader>

                        <CardContent className="pt-5">
                            <form onSubmit={handleCreate} className="space-y-4">
                                {/* Channel Type */}
                                <div className="space-y-1.5">
                                    <label className="text-xs font-medium text-slate-300">
                                        Channel Type
                                    </label>
                                    <div className="grid grid-cols-3 gap-2">
                                        {(
                                            [
                                                ['telegram', 'Telegram'],
                                                ['discord', 'Discord'],
                                                ['webhook', 'Webhook'],
                                            ] as const
                                        ).map(([key, label]) => (
                                            <button
                                                key={key}
                                                type="button"
                                                onClick={() => setData('type', key)}
                                                className={`rounded-lg border px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
                                                    data.type === key
                                                        ? 'border-cyan-500/60 bg-cyan-500/15 text-cyan-200'
                                                        : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                                                }`}
                                            >
                                                {label}
                                            </button>
                                        ))}
                                    </div>
                                </div>

                                <div className="space-y-1.5">
                                    <label className="text-xs font-medium text-slate-300">
                                        Channel Name <span className="text-rose-400">*</span>
                                    </label>
                                    <Input
                                        value={data.name}
                                        onChange={(e) => setData('name', e.target.value)}
                                        placeholder={
                                            data.type === 'telegram'
                                                ? 'e.g. SecOps Telegram Group'
                                                : data.type === 'discord'
                                                  ? 'e.g. Discord #cve-alerts'
                                                  : 'e.g. n8n / SIEM Webhook'
                                        }
                                        required
                                    />
                                    {errors.name && (
                                        <p className="text-xs text-rose-400">{errors.name}</p>
                                    )}
                                </div>

                                {data.type === 'telegram' ? (
                                    <>
                                        <div className="space-y-1.5">
                                            <label className="text-xs font-medium text-slate-300">
                                                Bot Token <span className="text-rose-400">*</span>
                                            </label>
                                            <Input
                                                type="password"
                                                value={data.bot_token}
                                                onChange={(e) =>
                                                    setData('bot_token', e.target.value)
                                                }
                                                placeholder="123456789:AAH..."
                                                required
                                            />
                                            {errors.bot_token && (
                                                <p className="text-xs text-rose-400">
                                                    {errors.bot_token}
                                                </p>
                                            )}
                                        </div>

                                        <div className="grid grid-cols-3 gap-2">
                                            <div className="col-span-2 space-y-1.5">
                                                <label className="text-xs font-medium text-slate-300">
                                                    Chat / Group ID{' '}
                                                    <span className="text-rose-400">*</span>
                                                </label>
                                                <Input
                                                    value={data.chat_id}
                                                    onChange={(e) =>
                                                        setData('chat_id', e.target.value)
                                                    }
                                                    placeholder="-1001234567890"
                                                    required
                                                />
                                                {errors.chat_id && (
                                                    <p className="text-xs text-rose-400">
                                                        {errors.chat_id}
                                                    </p>
                                                )}
                                            </div>
                                            <div className="space-y-1.5">
                                                <label className="text-xs font-medium text-slate-300">
                                                    Topic ID
                                                </label>
                                                <Input
                                                    value={data.thread_id}
                                                    onChange={(e) =>
                                                        setData('thread_id', e.target.value)
                                                    }
                                                    placeholder="Optional"
                                                />
                                            </div>
                                        </div>
                                        <p className="text-[11px] text-slate-500">
                                            Personal chat memakai angka positif (<code>12345...</code>
                                            ), sedangkan Group/Supergroup diawali minus (
                                            <code>-100...</code>).
                                        </p>
                                    </>
                                ) : (
                                    <div className="space-y-1.5">
                                        <label className="text-xs font-medium text-slate-300">
                                            Webhook URL <span className="text-rose-400">*</span>
                                        </label>
                                        <Input
                                            type="url"
                                            value={data.webhook_url}
                                            onChange={(e) => setData('webhook_url', e.target.value)}
                                            placeholder={
                                                data.type === 'discord'
                                                    ? 'https://discord.com/api/webhooks/...'
                                                    : 'https://hooks.example.com/vpspatrol'
                                            }
                                            required
                                        />
                                        {errors.webhook_url && (
                                            <p className="text-xs text-rose-400">
                                                {errors.webhook_url}
                                            </p>
                                        )}
                                    </div>
                                )}

                                {/* Severity Filter */}
                                <div className="space-y-1.5">
                                    <label className="text-xs font-medium text-slate-300">
                                        Minimum Alert Threshold
                                    </label>
                                    <select
                                        value={data.min_severity}
                                        onChange={(e) =>
                                            setData(
                                                'min_severity',
                                                e.target.value as 'kev_only' | 'critical' | 'high'
                                            )
                                        }
                                        className="flex h-9 w-full rounded-lg border border-slate-700/90 bg-slate-950/80 px-3 text-sm text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/50"
                                    >
                                        <option value="kev_only">
                                            Exploited (CISA KEV) Only
                                        </option>
                                        <option value="critical">Critical (CVSS ≥ 9.0) + KEV</option>
                                        <option value="high">High + Critical + KEV</option>
                                    </select>
                                </div>

                                {/* Optional Server Scope */}
                                <div className="grid grid-cols-2 gap-2">
                                    <div className="space-y-1.5">
                                        <label className="text-xs font-medium text-slate-300">
                                            Scope: Environment
                                        </label>
                                        <select
                                            value={data.environment_filter}
                                            onChange={(e) =>
                                                setData('environment_filter', e.target.value)
                                            }
                                            className="flex h-9 w-full rounded-lg border border-slate-700/90 bg-slate-950/80 px-2.5 text-xs text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/50"
                                        >
                                            <option value="">All Environments</option>
                                            <option value="production">Production Only</option>
                                            <option value="staging">Staging Only</option>
                                            <option value="development">Development Only</option>
                                            <option value="testing">Testing Only</option>
                                        </select>
                                    </div>
                                    <div className="space-y-1.5">
                                        <label className="text-xs font-medium text-slate-300">
                                            Scope: Tag
                                        </label>
                                        <Input
                                            value={data.tag_filter}
                                            onChange={(e) => setData('tag_filter', e.target.value)}
                                            placeholder="Optional (e.g. db)"
                                        />
                                    </div>
                                </div>

                                <Button type="submit" className="w-full" disabled={processing}>
                                    {processing ? 'Saving...' : 'Save Alert Channel'}
                                </Button>
                            </form>
                        </CardContent>
                    </Card>

                    {/* Configured Channels List */}
                    <Card className="lg:col-span-7">
                        <CardHeader className="border-b border-slate-800/80">
                            <CardTitle className="flex items-center gap-2">
                                <BellRing className="h-4 w-4 text-cyan-400" />
                                Configured Channels ({channels.length})
                            </CardTitle>
                            <CardDescription>
                                Hanya kerentanan baru (belum pernah di-alert) yang dikirim dalam 1
                                pesan ringkasan per server.
                            </CardDescription>
                        </CardHeader>

                        <CardContent className="divide-y divide-slate-800/70 pt-2">
                            {channels.length === 0 ? (
                                <div className="py-12 text-center text-sm text-slate-400">
                                    <BellRing className="mx-auto mb-2 h-8 w-8 text-slate-600" />
                                    Belum ada channel alert. Tambahkan Telegram atau Discord di
                                    sebelah kiri.
                                </div>
                            ) : (
                                channels.map((ch) => (
                                    <div key={ch.id} className="space-y-2 py-4">
                                        <div className="flex flex-wrap items-start justify-between gap-3">
                                            <div className="space-y-1">
                                                <div className="flex flex-wrap items-center gap-2">
                                                    {ch.type === 'webhook' ? (
                                                        <Webhook className="h-4 w-4 text-sky-400" />
                                                    ) : (
                                                        <MessageSquare className="h-4 w-4 text-cyan-400" />
                                                    )}
                                                    <span className="font-semibold text-slate-100">
                                                        {ch.name}
                                                    </span>
                                                    <Badge
                                                        variant="secondary"
                                                        className="font-mono uppercase"
                                                    >
                                                        {ch.type}
                                                    </Badge>
                                                    <Badge
                                                        variant={
                                                            ch.is_active ? 'online' : 'offline'
                                                        }
                                                    >
                                                        {ch.is_active ? 'Active' : 'Paused'}
                                                    </Badge>
                                                </div>
                                                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-slate-400">
                                                    <span>{ch.masked_target}</span>
                                                    <span>•</span>
                                                    <span className="text-cyan-300/90">
                                                        {severityLabel(ch.min_severity)}
                                                    </span>
                                                    {(ch.environment_filter || ch.tag_filter) && (
                                                        <>
                                                            <span>•</span>
                                                            <span className="text-amber-300/90">
                                                                Scope:{' '}
                                                                {[
                                                                    ch.environment_filter?.toUpperCase(),
                                                                    ch.tag_filter
                                                                        ? `#${ch.tag_filter}`
                                                                        : null,
                                                                ]
                                                                    .filter(Boolean)
                                                                    .join(' ')}
                                                            </span>
                                                        </>
                                                    )}
                                                    <span>•</span>
                                                    <span>
                                                        Last sent:{' '}
                                                        {formatRelativeTime(ch.last_sent_at)}
                                                    </span>
                                                </div>
                                            </div>

                                            <div className="flex items-center gap-1.5">
                                                <Button
                                                    size="sm"
                                                    variant="secondary"
                                                    onClick={() => handleTest(ch)}
                                                    disabled={testingId === ch.id}
                                                >
                                                    <Send className="h-3.5 w-3.5" />
                                                    {testingId === ch.id ? 'Sending...' : 'Test'}
                                                </Button>
                                                <Button
                                                    size="icon"
                                                    variant="ghost"
                                                    className="h-8 w-8"
                                                    onClick={() => handleToggle(ch)}
                                                    title={
                                                        ch.is_active
                                                            ? 'Pause channel'
                                                            : 'Enable channel'
                                                    }
                                                >
                                                    {ch.is_active ? (
                                                        <Pause className="h-4 w-4 text-amber-400" />
                                                    ) : (
                                                        <Play className="h-4 w-4 text-emerald-400" />
                                                    )}
                                                </Button>
                                                <Button
                                                    size="icon"
                                                    variant="ghost"
                                                    className="h-8 w-8 text-slate-400 hover:text-rose-400"
                                                    onClick={() => handleDelete(ch)}
                                                    title="Delete channel"
                                                >
                                                    <Trash2 className="h-4 w-4" />
                                                </Button>
                                            </div>
                                        </div>

                                        {ch.last_error && (
                                            <div className="flex items-start gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                                                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
                                                <span className="break-all">{ch.last_error}</span>
                                            </div>
                                        )}
                                    </div>
                                ))
                            )}
                        </CardContent>
                    </Card>
                </div>
            </div>
        </AppLayout>
    );
}
