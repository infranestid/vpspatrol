import * as React from 'react';
import { Head, router } from '@inertiajs/react';
import {
    ClipboardList,
    Download,
    Search,
    ShieldCheck,
} from 'lucide-react';
import { AppLayout } from '@/Layouts/AppLayout';
import { Button } from '@/components/ui/button';
import { Card, CardHeader } from '@/components/ui/card';
import { formatRelativeTime } from '@/lib/utils';

interface AuditLogEntry {
    id: number;
    actor_name: string;
    actor_email: string | null;
    action: string;
    target_type: string | null;
    target_label: string | null;
    details: Record<string, unknown> | null;
    ip_address: string | null;
    created_at: string | null;
}

interface AuditLogIndexProps {
    logs: AuditLogEntry[];
    totalCount: number;
    filters: {
        category: string;
        search: string;
    };
}

export default function AuditLogIndex({
    logs,
    totalCount,
    filters,
}: AuditLogIndexProps) {
    const [searchInput, setSearchInput] = React.useState(filters.search);

    const applyFilters = (next: Partial<AuditLogIndexProps['filters']>) => {
        const merged = { ...filters, ...next };
        router.get(
            '/audit-log',
            {
                category: merged.category === 'all' ? undefined : merged.category,
                search: merged.search || undefined,
            },
            { preserveState: true, preserveScroll: true, replace: true }
        );
    };

    const handleSearch = (e: React.FormEvent) => {
        e.preventDefault();
        applyFilters({ search: searchInput.trim() });
    };

    const actionBadgeStyle = (action: string) => {
        if (action.includes('deleted')) {
            return 'border-rose-500/40 bg-rose-500/15 text-rose-300';
        }
        if (action.startsWith('vuln.')) {
            return 'border-amber-500/40 bg-amber-500/15 text-amber-300';
        }
        if (action.startsWith('auth.')) {
            return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300';
        }
        if (action.startsWith('user.')) {
            return 'border-purple-500/40 bg-purple-500/15 text-purple-300';
        }
        return 'border-cyan-500/40 bg-cyan-500/15 text-cyan-300';
    };

    return (
        <AppLayout>
            <Head title="Audit & Activity Log" />

            <div className="space-y-6">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
                    <div>
                        <h1 className="text-2xl font-bold tracking-tight text-white">
                            Audit &amp; Activity Log
                        </h1>
                        <p className="mt-1 text-sm text-slate-400">
                            Immutable governance trail of logins, server changes, risk triage
                            decisions, alert channels, and team RBAC actions ({totalCount.toLocaleString()}{' '}
                            total events).
                        </p>
                    </div>
                    <a
                        href={`/audit-log/export.csv?${new URLSearchParams({
                            ...(filters.category !== 'all' ? { category: filters.category } : {}),
                            ...(filters.search ? { search: filters.search } : {}),
                        }).toString()}`}
                    >
                        <Button variant="outline" size="sm">
                            <Download className="h-3.5 w-3.5" />
                            Export CSV
                        </Button>
                    </a>
                </div>

                <Card>
                    <CardHeader className="flex flex-col gap-3 border-b border-slate-800/80 lg:flex-row lg:items-center lg:justify-between">
                        <div className="flex flex-wrap items-center gap-1.5">
                            {(
                                [
                                    ['all', 'All Events'],
                                    ['auth', 'Auth'],
                                    ['server', 'Servers'],
                                    ['vuln', 'Triage'],
                                    ['user', 'Users'],
                                    ['alert', 'Alerts'],
                                ] as const
                            ).map(([key, label]) => (
                                <button
                                    key={key}
                                    type="button"
                                    onClick={() => applyFilters({ category: key })}
                                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                                        filters.category === key
                                            ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/35'
                                            : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                                    }`}
                                >
                                    {label}
                                </button>
                            ))}
                        </div>

                        <form
                            onSubmit={handleSearch}
                            className="flex w-full max-w-sm items-center gap-2"
                        >
                            <div className="relative flex-1">
                                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                                <input
                                    type="text"
                                    value={searchInput}
                                    onChange={(e) => setSearchInput(e.target.value)}
                                    placeholder="Search user, action, target, IP..."
                                    className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                                />
                            </div>
                            <Button type="submit" size="sm" variant="secondary">
                                Search
                            </Button>
                        </form>
                    </CardHeader>

                    <div className="overflow-x-auto">
                        <table className="w-full text-left text-sm">
                            <thead>
                                <tr className="border-b border-slate-800/80 text-xs uppercase tracking-wider text-slate-400">
                                    <th className="px-5 py-3 font-medium">Time</th>
                                    <th className="px-5 py-3 font-medium">Actor</th>
                                    <th className="px-5 py-3 font-medium">Action</th>
                                    <th className="px-5 py-3 font-medium">Target &amp; Details</th>
                                    <th className="px-5 py-3 text-right font-medium">IP Address</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/60 text-xs">
                                {logs.length === 0 ? (
                                    <tr>
                                        <td
                                            colSpan={5}
                                            className="px-5 py-12 text-center text-slate-400"
                                        >
                                            <ClipboardList className="mx-auto mb-2 h-8 w-8 text-slate-600" />
                                            <p className="font-medium text-slate-300">
                                                No audit events recorded yet
                                            </p>
                                            <p className="mt-1 text-xs text-slate-500">
                                                Actions such as logins, server updates, and CVE
                                                triage will appear here automatically.
                                            </p>
                                        </td>
                                    </tr>
                                ) : (
                                    logs.map((entry) => (
                                        <tr
                                            key={entry.id}
                                            className="transition-colors hover:bg-slate-800/40"
                                        >
                                            <td className="px-5 py-3 align-top font-mono text-slate-300">
                                                <div>{formatRelativeTime(entry.created_at)}</div>
                                                {entry.created_at && (
                                                    <div className="text-[10px] text-slate-500">
                                                        {new Date(
                                                            entry.created_at
                                                        ).toLocaleString()}
                                                    </div>
                                                )}
                                            </td>
                                            <td className="px-5 py-3 align-top">
                                                <div className="font-medium text-slate-100">
                                                    {entry.actor_name}
                                                </div>
                                                {entry.actor_email && (
                                                    <div className="font-mono text-[10px] text-slate-500">
                                                        {entry.actor_email}
                                                    </div>
                                                )}
                                            </td>
                                            <td className="px-5 py-3 align-top">
                                                <span
                                                    className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10px] font-medium ${actionBadgeStyle(entry.action)}`}
                                                >
                                                    <ShieldCheck className="h-3 w-3" />
                                                    {entry.action}
                                                </span>
                                            </td>
                                            <td className="px-5 py-3 align-top">
                                                <div className="font-mono text-slate-200">
                                                    {entry.target_label || '—'}
                                                </div>
                                                {entry.details && (
                                                    <div className="mt-1 max-w-md truncate font-mono text-[10px] text-slate-500">
                                                        {JSON.stringify(entry.details)}
                                                    </div>
                                                )}
                                            </td>
                                            <td className="px-5 py-3 align-top text-right font-mono text-slate-400">
                                                {entry.ip_address || '—'}
                                            </td>
                                        </tr>
                                    ))
                                )}
                            </tbody>
                        </table>
                    </div>
                </Card>
            </div>
        </AppLayout>
    );
}
