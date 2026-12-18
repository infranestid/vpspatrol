import * as React from 'react';
import { Head, Link } from '@inertiajs/react';
import {
    AlertOctagon,
    Bug,
    ChevronRight,
    Download,
    FileText,
    Flame,
    Plus,
    Search,
    Server as ServerIcon,
    ShieldAlert,
    ShieldCheck,
} from 'lucide-react';
import { AppLayout } from '@/Layouts/AppLayout';
import { AddServerModal } from '@/components/AddServerModal';
import { CyberRiskIndexCard } from '@/components/CyberRiskIndexCard';
import {
    EnvironmentBadge,
    ServerCveBreakdown,
    ServerTagPills,
} from '@/components/SeverityBadges';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { formatRelativeTime } from '@/lib/utils';
import type { CyberRiskIndexPayload, DashboardKpis, ServerSummary } from '@/types';

interface DashboardProps {
    kpis: DashboardKpis;
    riskIndex: CyberRiskIndexPayload;
    servers: ServerSummary[];
    availableTags: string[];
    filters: {
        filter: string;
        environment: string;
        tag: string;
        search: string;
    };
}

export default function Dashboard({
    kpis,
    riskIndex,
    servers,
    availableTags,
    filters,
}: DashboardProps) {
    const [addOpen, setAddOpen] = React.useState(false);
    const [statusFilter, setStatusFilter] = React.useState(filters.filter || 'all');
    const [envFilter, setEnvFilter] = React.useState(filters.environment || 'all');
    const [tagFilter, setTagFilter] = React.useState(filters.tag || '');
    const [search, setSearch] = React.useState(filters.search ?? '');

    // Instant client-side filtering (0ms latency when switching tabs, env, tag, or typing search)
    const filteredServers = React.useMemo(() => {
        const needle = search.trim().toLowerCase();
        return servers.filter((s) => {
            if (statusFilter === 'vulnerable' && !s.is_vulnerable) return false;
            if (statusFilter === 'clean' && s.is_vulnerable) return false;
            if (envFilter !== 'all' && (s.environment || 'production').toLowerCase() !== envFilter) {
                return false;
            }
            if (tagFilter && !(s.tags ?? []).some((t) => t.toLowerCase() === tagFilter.toLowerCase())) {
                return false;
            }
            if (needle) {
                const hay = [s.name, s.hostname, s.ip_address, s.os_distro, ...(s.tags ?? [])]
                    .filter(Boolean)
                    .join(' ')
                    .toLowerCase();
                if (!hay.includes(needle)) return false;
            }
            return true;
        });
    }, [servers, statusFilter, envFilter, tagFilter, search]);

    const handleSearchSubmit = (e: React.FormEvent) => {
        e.preventDefault();
    };

    const reportQuery = new URLSearchParams();
    if (envFilter && envFilter !== 'all') {
        reportQuery.set('environment', envFilter);
    }
    if (tagFilter) {
        reportQuery.set('tag', tagFilter);
    }
    const reportQs = reportQuery.toString() ? `?${reportQuery.toString()}` : '';

    return (
        <AppLayout>
            <Head title="Security Dashboard" />

            <div className="space-y-6">
                {/* Page Header */}
                <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                    <div>
                        <h1 className="text-2xl font-bold tracking-tight text-white">
                            Fleet Security Overview
                        </h1>
                        <p className="mt-1 text-sm text-slate-400">
                            Real-time Linux package CVE matching powered by OSV.dev, NVD 2.0, and
                            CISA KEV.
                        </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                        <a href={`/reports/vulnerabilities.csv${reportQs}`}>
                            <Button variant="outline" size="sm">
                                <Download className="h-3.5 w-3.5" />
                                Export CSV
                            </Button>
                        </a>
                        <Link href={`/reports/executive${reportQs}`}>
                            <Button variant="secondary" size="sm">
                                <FileText className="h-3.5 w-3.5" />
                                Audit Report (PDF)
                            </Button>
                        </Link>
                        <Button size="sm" onClick={() => setAddOpen(true)}>
                            <Plus className="h-4 w-4" />
                            Add Server
                        </Button>
                    </div>
                </div>

                {/* Cyber Risk Index Executive Panel */}
                <CyberRiskIndexCard riskIndex={riskIndex} />

                {/* KPI Summary Cards */}
                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                    <Card>
                        <CardHeader className="flex flex-row items-center justify-between pb-2">
                            <CardTitle className="text-xs font-medium uppercase tracking-wider text-slate-400">
                                Total Servers
                            </CardTitle>
                            <ServerIcon className="h-4 w-4 text-cyan-400" />
                        </CardHeader>
                        <CardContent>
                            <div className="font-mono text-3xl font-bold text-white">
                                {kpis.total_servers}
                            </div>
                            <p className="mt-1 text-xs text-slate-400">
                                <span className="text-emerald-400 font-medium">
                                    {kpis.online_servers} online
                                </span>{' '}
                                reporting telemetry
                            </p>
                        </CardContent>
                    </Card>

                    <Card>
                        <CardHeader className="flex flex-row items-center justify-between pb-2">
                            <CardTitle className="text-xs font-medium uppercase tracking-wider text-slate-400">
                                Active CVEs
                            </CardTitle>
                            <Bug className="h-4 w-4 text-amber-400" />
                        </CardHeader>
                        <CardContent>
                            <div className="font-mono text-3xl font-bold text-white">
                                {kpis.active_cves}
                            </div>
                            <p className="mt-1 text-xs text-slate-400">
                                Open findings across all packages
                            </p>
                        </CardContent>
                    </Card>

                    <Card className={kpis.critical_servers > 0 ? 'border-rose-500/40' : ''}>
                        <CardHeader className="flex flex-row items-center justify-between pb-2">
                            <CardTitle className="text-xs font-medium uppercase tracking-wider text-slate-400">
                                Critical Servers
                            </CardTitle>
                            <AlertOctagon className="h-4 w-4 text-rose-400" />
                        </CardHeader>
                        <CardContent>
                            <div className="font-mono text-3xl font-bold text-rose-300">
                                {kpis.critical_servers}
                            </div>
                            <p className="mt-1 text-xs text-slate-400">
                                Hosts with CVSS ≥ 9.0 findings
                            </p>
                        </CardContent>
                    </Card>

                    <Card
                        className={
                            kpis.kev_findings > 0
                                ? 'border-red-500/50 bg-gradient-to-br from-red-950/40 to-slate-900/70'
                                : ''
                        }
                    >
                        <CardHeader className="flex flex-row items-center justify-between pb-2">
                            <CardTitle className="text-xs font-medium uppercase tracking-wider text-slate-400">
                                CISA KEV Findings
                            </CardTitle>
                            <Flame className="h-4 w-4 text-red-400" />
                        </CardHeader>
                        <CardContent>
                            <div className="font-mono text-3xl font-bold text-red-300">
                                {kpis.kev_findings}
                            </div>
                            <p className="mt-1 text-xs text-slate-400">
                                Known exploited ({kpis.kev_catalog_size.toLocaleString()} KEVs
                                synced)
                            </p>
                        </CardContent>
                    </Card>
                </div>

                {/* Server Fleet Table */}
                <Card>
                    <CardHeader className="flex flex-col gap-3 border-b border-slate-800/80 lg:flex-row lg:items-center lg:justify-between">
                        <div className="flex flex-wrap items-center gap-2">
                            {(
                                [
                                    ['all', 'All Servers'],
                                    ['vulnerable', 'Vulnerable'],
                                    ['clean', 'Clean'],
                                ] as const
                            ).map(([key, label]) => (
                                <button
                                    key={key}
                                    type="button"
                                    onClick={() => setStatusFilter(key)}
                                    className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                                        statusFilter === key
                                            ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/35'
                                            : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                                    }`}
                                >
                                    {label}
                                </button>
                            ))}

                            <select
                                value={envFilter}
                                onChange={(e) => setEnvFilter(e.target.value)}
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
                                    value={tagFilter}
                                    onChange={(e) => setTagFilter(e.target.value)}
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

                        <form onSubmit={handleSearchSubmit} className="relative w-full sm:w-72">
                            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                            <Input
                                value={search}
                                onChange={(e) => setSearch(e.target.value)}
                                placeholder="Filter hostname, IP, OS..."
                                className="pl-9"
                            />
                        </form>
                    </CardHeader>

                    <div className="overflow-x-auto">
                        <table className="w-full text-left text-sm">
                            <thead>
                                <tr className="border-b border-slate-800/80 text-xs uppercase tracking-wider text-slate-400">
                                    <th className="px-5 py-3 font-medium">Server</th>
                                    <th className="px-5 py-3 font-medium">Status</th>
                                    <th className="px-5 py-3 font-medium">OS / Kernel</th>
                                    <th className="px-5 py-3 font-medium">Vulnerabilities</th>
                                    <th className="px-5 py-3 font-medium">Last Seen</th>
                                    <th className="px-5 py-3 text-right font-medium">Detail</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/60">
                                {filteredServers.length === 0 ? (
                                    <tr>
                                        <td
                                            colSpan={6}
                                            className="px-5 py-12 text-center text-sm text-slate-400"
                                        >
                                            <div className="mx-auto flex max-w-sm flex-col items-center gap-2">
                                                <ShieldCheck className="h-8 w-8 text-slate-600" />
                                                <p className="font-medium text-slate-300">
                                                    No servers match your filter
                                                </p>
                                                <p className="text-xs text-slate-500">
                                                    Register a Linux VPS and run the lightweight
                                                    agent script to start CVE monitoring.
                                                </p>
                                            </div>
                                        </td>
                                    </tr>
                                ) : (
                                    filteredServers.map((server) => (
                                        <tr
                                            key={server.id}
                                            className="transition-colors hover:bg-slate-800/40"
                                        >
                                            <td className="px-5 py-3.5">
                                                <Link
                                                    href={`/servers/${server.id}`}
                                                    className="group block"
                                                >
                                                    <div className="flex flex-wrap items-center gap-2 font-medium text-slate-100 group-hover:text-cyan-300">
                                                        {server.is_vulnerable ? (
                                                            <ShieldAlert className="h-4 w-4 text-rose-400" />
                                                        ) : (
                                                            <ShieldCheck className="h-4 w-4 text-emerald-400" />
                                                        )}
                                                        {server.name}
                                                        <EnvironmentBadge
                                                            environment={server.environment}
                                                        />
                                                        {server.reboot_required && (
                                                            <span className="rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-amber-300">
                                                                Reboot
                                                            </span>
                                                        )}
                                                    </div>
                                                    <div className="mt-0.5 font-mono text-xs text-slate-400">
                                                        {server.hostname || 'Awaiting agent'}{' '}
                                                        {server.ip_address
                                                            ? `• ${server.ip_address}`
                                                            : ''}
                                                    </div>
                                                    <ServerTagPills tags={server.tags} />
                                                </Link>
                                            </td>
                                            <td className="px-5 py-3.5">
                                                <Badge
                                                    variant={
                                                        server.is_online ? 'online' : 'offline'
                                                    }
                                                >
                                                    <span
                                                        className={`h-1.5 w-1.5 rounded-full ${
                                                            server.is_online
                                                                ? 'bg-emerald-400'
                                                                : 'bg-slate-500'
                                                        }`}
                                                    />
                                                    {server.is_online
                                                        ? 'Online'
                                                        : server.status === 'pending'
                                                          ? 'Pending'
                                                          : 'Offline'}
                                                </Badge>
                                            </td>
                                            <td className="px-5 py-3.5">
                                                <div className="text-xs font-medium text-slate-200 capitalize">
                                                    {server.os_distro
                                                        ? `${server.os_distro} ${server.os_version ?? ''}`
                                                        : '—'}
                                                </div>
                                                <div className="font-mono text-[11px] text-slate-500">
                                                    {server.kernel_version || 'No kernel telemetry'}
                                                </div>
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
                                            <td className="px-5 py-3.5 font-mono text-xs text-slate-400">
                                                {formatRelativeTime(server.last_seen_at)}
                                            </td>
                                            <td className="px-5 py-3.5 text-right">
                                                <Link
                                                    href={`/servers/${server.id}`}
                                                    className="inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium text-cyan-400 hover:bg-cyan-500/10"
                                                >
                                                    Inspect
                                                    <ChevronRight className="h-3.5 w-3.5" />
                                                </Link>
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
