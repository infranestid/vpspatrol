import * as React from 'react';
import { Head, Link, router } from '@inertiajs/react';
import { KeyRound, Plus, Search, Server as ServerIcon, Trash2 } from 'lucide-react';
import { AppLayout } from '@/Layouts/AppLayout';
import { AddServerModal } from '@/components/AddServerModal';
import {
    EnvironmentBadge,
    ServerCveBreakdown,
    ServerTagPills,
} from '@/components/SeverityBadges';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardHeader } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { formatRelativeTime } from '@/lib/utils';
import type { ServerSummary } from '@/types';

interface ServersIndexProps {
    servers: ServerSummary[];
    availableTags: string[];
    filters: {
        search: string;
        environment: string;
        tag: string;
    };
}

export default function ServersIndex({
    servers,
    availableTags,
    filters,
}: ServersIndexProps) {
    const [addOpen, setAddOpen] = React.useState(false);
    const [search, setSearch] = React.useState(filters.search ?? '');

    const applyFilters = (next: Partial<ServersIndexProps['filters']>) => {
        const merged = { ...filters, search, ...next };
        router.get(
            '/servers',
            {
                search: merged.search.trim() || undefined,
                environment: merged.environment === 'all' ? undefined : merged.environment,
                tag: merged.tag || undefined,
            },
            { preserveState: true, replace: true }
        );
    };

    const handleSearch = (e: React.FormEvent) => {
        e.preventDefault();
        applyFilters({ search });
    };

    const handleDelete = (server: ServerSummary) => {
        if (
            !window.confirm(
                `Delete server "${server.name}"? Its API token and vulnerability snapshots will be removed.`
            )
        ) {
            return;
        }
        router.delete(`/servers/${server.id}`);
    };

    return (
        <AppLayout>
            <Head title="Servers" />

            <div className="space-y-6">
                <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                    <div>
                        <h1 className="text-2xl font-bold tracking-tight text-white">
                            Server Management
                        </h1>
                        <p className="mt-1 text-sm text-slate-400">
                            Manage Linux VPS nodes, Sanctum API tokens, and package telemetry.
                        </p>
                    </div>
                    <Button onClick={() => setAddOpen(true)}>
                        <Plus className="h-4 w-4" />
                        Register Server
                    </Button>
                </div>

                <Card>
                    <CardHeader className="flex flex-col gap-3 border-b border-slate-800/80 lg:flex-row lg:items-center lg:justify-between">
                        <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-slate-400">
                            <span>
                                Showing{' '}
                                <span className="font-mono text-slate-200">{servers.length}</span>{' '}
                                registered servers
                            </span>
                            <select
                                value={filters.environment || 'all'}
                                onChange={(e) => applyFilters({ environment: e.target.value })}
                                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                            >
                                <option value="all">Env: All</option>
                                <option value="production">Env: Production</option>
                                <option value="staging">Env: Staging</option>
                                <option value="development">Env: Development</option>
                                <option value="testing">Env: Testing</option>
                            </select>
                            {availableTags.length > 0 && (
                                <select
                                    value={filters.tag || ''}
                                    onChange={(e) => applyFilters({ tag: e.target.value })}
                                    className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                                >
                                    <option value="">Tag: All</option>
                                    {availableTags.map((t) => (
                                        <option key={t} value={t}>
                                            #{t}
                                        </option>
                                    ))}
                                </select>
                            )}
                        </div>
                        <form onSubmit={handleSearch} className="relative w-full sm:w-72">
                            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                            <Input
                                value={search}
                                onChange={(e) => setSearch(e.target.value)}
                                placeholder="Search name, hostname, IP..."
                                className="pl-9"
                            />
                        </form>
                    </CardHeader>

                    <div className="overflow-x-auto">
                        <table className="w-full text-left text-sm">
                            <thead>
                                <tr className="border-b border-slate-800/80 text-xs uppercase tracking-wider text-slate-400">
                                    <th className="whitespace-nowrap px-5 py-3 font-medium">Server</th>
                                    <th className="whitespace-nowrap px-5 py-3 font-medium">Status</th>
                                    <th className="whitespace-nowrap px-5 py-3 font-medium">Packages</th>
                                    <th className="whitespace-nowrap px-5 py-3 font-medium">Findings</th>
                                    <th className="whitespace-nowrap px-5 py-3 font-medium">Last Check-in</th>
                                    <th className="whitespace-nowrap px-5 py-3 text-right font-medium">Actions</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/60">
                                {servers.length === 0 ? (
                                    <tr>
                                        <td
                                            colSpan={6}
                                            className="px-5 py-12 text-center text-slate-400"
                                        >
                                            <ServerIcon className="mx-auto mb-2 h-8 w-8 text-slate-600" />
                                            No servers registered yet.
                                        </td>
                                    </tr>
                                ) : (
                                    servers.map((server) => (
                                        <tr
                                            key={server.id}
                                            className="transition-colors hover:bg-slate-800/40"
                                        >
                                            <td className="px-5 py-3.5">
                                                <div className="flex flex-wrap items-center gap-2">
                                                    <Link
                                                        href={`/servers/${server.id}`}
                                                        className="font-medium text-slate-100 hover:text-cyan-300"
                                                    >
                                                        {server.name}
                                                    </Link>
                                                    <EnvironmentBadge
                                                        environment={server.environment}
                                                    />
                                                </div>
                                                <div className="font-mono text-xs text-slate-400">
                                                    {server.hostname || 'Pending agent'}{' '}
                                                    {server.ip_address ? `• ${server.ip_address}` : ''}
                                                </div>
                                                <ServerTagPills tags={server.tags} />
                                            </td>
                                            <td className="px-5 py-3.5">
                                                <Badge
                                                    variant={server.is_online ? 'online' : 'offline'}
                                                >
                                                    {server.is_online
                                                        ? 'Online'
                                                        : server.status === 'pending'
                                                          ? 'Pending'
                                                          : 'Offline'}
                                                </Badge>
                                            </td>
                                            <td className="px-5 py-3.5 font-mono text-xs text-slate-300">
                                                {server.packages_count.toLocaleString()}
                                            </td>
                                            <td className="px-5 py-3.5">
                                                <ServerCveBreakdown
                                                    critical={server.critical_count}
                                                    high={server.high_count}
                                                    medium={server.medium_count}
                                                    low={server.low_count}
                                                    kev={server.kev_count}
                                                />
                                            </td>
                                            <td className="whitespace-nowrap px-5 py-3.5 font-mono text-xs text-slate-400">
                                                {formatRelativeTime(server.last_seen_at)}
                                            </td>
                                            <td className="whitespace-nowrap px-5 py-3.5 text-right">
                                                <div className="inline-flex flex-nowrap items-center gap-1.5">
                                                    <Link href={`/servers/${server.id}`}>
                                                        <Button
                                                            size="sm"
                                                            variant="secondary"
                                                            className="whitespace-nowrap"
                                                        >
                                                            <KeyRound className="h-3.5 w-3.5 shrink-0" />
                                                            Agent &amp; CVEs
                                                        </Button>
                                                    </Link>
                                                    <Button
                                                        size="icon"
                                                        variant="ghost"
                                                        className="h-8 w-8 text-slate-400 hover:text-rose-400"
                                                        onClick={() => handleDelete(server)}
                                                        title="Delete server"
                                                    >
                                                        <Trash2 className="h-4 w-4" />
                                                    </Button>
                                                </div>
                                            </td>
                                        </tr>
                                    ))
                                )}
                            </tbody>
                        </table>
                    </div>
                </Card>
            </div>

            <AddServerModal open={addOpen} onClose={() => setAddOpen(false)} />
        </AppLayout>
    );
}
