import * as React from 'react';
import { Head, Link, router } from '@inertiajs/react';
import {
    ArrowRight,
    ChevronDown,
    ChevronRight,
    Clock,
    ExternalLink,
    Flame,
    Layers,
    Search,
    Server as ServerIcon,
    ShieldAlert,
    ShieldCheck,
    ShieldOff,
    SlidersHorizontal,
} from 'lucide-react';
import { AppLayout } from '@/Layouts/AppLayout';
import {
    CvssPill,
    EpssPill,
    KevBadge,
    SeverityBadge,
    SlaDueBadge,
} from '@/components/SeverityBadges';
import {
    TriageModal,
    TriageStatusBadge,
    type TriageTarget,
} from '@/components/TriageModal';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { formatRelativeTime } from '@/lib/utils';
import type {
    GlobalCveGroup,
    VulnerabilityExplorerSummary,
} from '@/types';

interface VulnerabilitiesIndexProps {
    summary: VulnerabilityExplorerSummary;
    cves: GlobalCveGroup[];
    filters: {
        search: string;
        severity: string;
        status: string;
        environment: string;
        kev_only: boolean;
        high_epss: boolean;
    };
}

export default function VulnerabilitiesIndex({
    summary,
    cves,
    filters,
}: VulnerabilitiesIndexProps) {
    const [searchInput, setSearchInput] = React.useState(filters.search);
    const [expandedCves, setExpandedCves] = React.useState<Record<number, boolean>>({});
    const [triageTarget, setTriageTarget] = React.useState<TriageTarget | null>(null);

    const applyFilters = (next: Partial<VulnerabilitiesIndexProps['filters']>) => {
        const merged = { ...filters, ...next };
        router.get(
            '/vulnerabilities',
            {
                search: merged.search || undefined,
                severity: merged.severity === 'ALL' ? undefined : merged.severity,
                status: merged.status === 'active' ? undefined : merged.status,
                environment: merged.environment === 'all' ? undefined : merged.environment,
                kev_only: merged.kev_only ? 1 : undefined,
                high_epss: merged.high_epss ? 1 : undefined,
            },
            { preserveState: true, preserveScroll: true, replace: true }
        );
    };

    const handleSearchSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        applyFilters({ search: searchInput.trim() });
    };

    const toggleExpand = (cveDbId: number) => {
        setExpandedCves((prev) => ({ ...prev, [cveDbId]: !prev[cveDbId] }));
    };

    return (
        <AppLayout>
            <Head title="Global CVE Explorer" />

            <div className="space-y-6">
                {/* Header */}
                <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
                    <div>
                        <h1 className="text-2xl font-bold tracking-tight text-white">
                            Global CVE Explorer
                        </h1>
                        <p className="mt-1 text-sm text-slate-400">
                            Cross-fleet vulnerability blast radius, CISA KEV prioritization, and
                            centralized risk triage across all monitored Linux servers.
                        </p>
                    </div>
                </div>

                {/* KPI Summary Strip */}
                <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                    <Card>
                        <CardContent className="p-4">
                            <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
                                <span>Unique Active CVEs</span>
                                <ShieldAlert className="h-4 w-4 text-cyan-400" />
                            </div>
                            <div className="mt-1.5 font-mono text-2xl font-bold text-white">
                                {summary.unique_active_cves}
                            </div>
                            <p className="mt-0.5 text-xs text-slate-500">
                                {summary.total_active_findings} total finding(s)
                            </p>
                        </CardContent>
                    </Card>

                    <Card className="border-red-500/35 bg-red-950/20">
                        <CardContent className="p-4">
                            <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-red-300/90">
                                <span>Exploited (CISA KEV)</span>
                                <Flame className="h-4 w-4 text-red-400" />
                            </div>
                            <div className="mt-1.5 font-mono text-2xl font-bold text-red-300">
                                {summary.kev_cves}
                            </div>
                            <p className="mt-0.5 text-xs text-red-300/70">
                                Unique KEV CVEs in fleet
                            </p>
                        </CardContent>
                    </Card>

                    <Card>
                        <CardContent className="p-4">
                            <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
                                <span>Affected Servers</span>
                                <ServerIcon className="h-4 w-4 text-orange-400" />
                            </div>
                            <div className="mt-1.5 font-mono text-2xl font-bold text-orange-300">
                                {summary.affected_servers}
                            </div>
                            <p className="mt-0.5 text-xs text-slate-500">
                                Hosts with active risk
                            </p>
                        </CardContent>
                    </Card>

                    <Card>
                        <CardContent className="p-4">
                            <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
                                <span>Suppressed / Accepted</span>
                                <ShieldOff className="h-4 w-4 text-amber-400" />
                            </div>
                            <div className="mt-1.5 font-mono text-2xl font-bold text-amber-300">
                                {summary.suppressed_findings}
                            </div>
                            <p className="mt-0.5 text-xs text-slate-500">
                                Accepted risk &amp; false positives
                            </p>
                        </CardContent>
                    </Card>
                </div>

                {/* Filters & Grouped CVE Table */}
                <Card>
                    <CardHeader className="space-y-3 border-b border-slate-800/80">
                        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                            <form
                                onSubmit={handleSearchSubmit}
                                className="flex w-full max-w-md items-center gap-2"
                            >
                                <div className="relative flex-1">
                                    <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                                    <input
                                        type="text"
                                        value={searchInput}
                                        onChange={(e) => setSearchInput(e.target.value)}
                                        placeholder="Search CVE-2024-..., package (openssl), or server..."
                                        className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                                    />
                                </div>
                                <Button type="submit" size="sm" variant="secondary">
                                    Search
                                </Button>
                                {filters.search && (
                                    <Button
                                        type="button"
                                        size="sm"
                                        variant="ghost"
                                        onClick={() => {
                                            setSearchInput('');
                                            applyFilters({ search: '' });
                                        }}
                                    >
                                        Clear
                                    </Button>
                                )}
                            </form>

                            <div className="flex flex-wrap items-center gap-2">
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

                                <select
                                    value={filters.status}
                                    onChange={(e) => applyFilters({ status: e.target.value })}
                                    className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                                >
                                    <option value="active">Status: Active Risk</option>
                                    <option value="all">Status: All Non-Fixed</option>
                                    <option value="open">Status: Open Only</option>
                                    <option value="in_progress">Status: In Progress</option>
                                    <option value="accepted_risk">Status: Accepted Risk</option>
                                    <option value="false_positive">Status: False Positive</option>
                                </select>

                                <button
                                    type="button"
                                    onClick={() => applyFilters({ kev_only: !filters.kev_only })}
                                    className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                                        filters.kev_only
                                            ? 'border-red-500/60 bg-red-600/20 text-red-200'
                                            : 'border-slate-700 bg-slate-900 text-slate-300 hover:border-slate-600'
                                    }`}
                                >
                                    <Flame className="h-3.5 w-3.5 text-red-400" />
                                    KEV Only
                                </button>

                                <button
                                    type="button"
                                    onClick={() => applyFilters({ high_epss: !filters.high_epss })}
                                    className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                                        filters.high_epss
                                            ? 'border-orange-500/60 bg-orange-600/20 text-orange-200'
                                            : 'border-slate-700 bg-slate-900 text-slate-300 hover:border-slate-600'
                                    }`}
                                >
                                    EPSS ≥ 50%
                                </button>
                            </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                            {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map(
                                (sev) => (
                                    <button
                                        key={sev}
                                        type="button"
                                        onClick={() => applyFilters({ severity: sev })}
                                        className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                                            filters.severity === sev
                                                ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/35'
                                                : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                                        }`}
                                    >
                                        {sev}
                                    </button>
                                )
                            )}
                            <span className="ml-auto font-mono text-[11px] text-slate-500">
                                Showing {cves.length} unique CVE(s)
                            </span>
                        </div>
                    </CardHeader>

                    <div className="overflow-x-auto">
                        <table className="w-full text-left text-sm">
                            <thead>
                                <tr className="border-b border-slate-800/80 text-xs uppercase tracking-wider text-slate-400">
                                    <th className="w-8 px-3 py-3" />
                                    <th className="whitespace-nowrap px-4 py-3 font-medium">CVE / Advisory</th>
                                    <th className="whitespace-nowrap px-4 py-3 font-medium">Severity &amp; CVSS</th>
                                    <th className="whitespace-nowrap px-4 py-3 font-medium">Packages</th>
                                    <th className="whitespace-nowrap px-4 py-3 font-medium">Blast Radius</th>
                                    <th className="whitespace-nowrap px-4 py-3 text-right font-medium">Triage</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/60">
                                {cves.length === 0 ? (
                                    <tr>
                                        <td
                                            colSpan={6}
                                            className="px-5 py-14 text-center text-slate-400"
                                        >
                                            <ShieldCheck className="mx-auto mb-2 h-8 w-8 text-emerald-500/70" />
                                            <p className="font-medium text-slate-200">
                                                No matching CVEs found
                                            </p>
                                            <p className="mt-1 text-xs text-slate-500">
                                                Try broadening your severity, status, or search
                                                filters.
                                            </p>
                                        </td>
                                    </tr>
                                ) : (
                                    cves.map((cve) => {
                                        const isExpanded = !!expandedCves[cve.cve_db_id];
                                        return (
                                            <React.Fragment key={cve.cve_db_id}>
                                                <tr className="transition-colors hover:bg-slate-800/40">
                                                    <td className="px-3 py-3.5 align-top">
                                                        <button
                                                            type="button"
                                                            onClick={() =>
                                                                toggleExpand(cve.cve_db_id)
                                                            }
                                                            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
                                                            title="Show affected servers"
                                                        >
                                                            {isExpanded ? (
                                                                <ChevronDown className="h-4 w-4 text-cyan-400" />
                                                            ) : (
                                                                <ChevronRight className="h-4 w-4" />
                                                            )}
                                                        </button>
                                                    </td>

                                                    <td className="px-4 py-3.5 align-top">
                                                        <div className="flex flex-wrap items-center gap-2">
                                                            <a
                                                                href={
                                                                    cve.cve_id.startsWith('CVE-')
                                                                        ? `https://www.cve.org/CVERecord?id=${cve.cve_id}`
                                                                        : `https://osv.dev/vulnerability/${cve.osv_id || cve.cve_id}`
                                                                }
                                                                target="_blank"
                                                                rel="noreferrer"
                                                                className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-cyan-300 hover:underline"
                                                            >
                                                                {cve.cve_id}
                                                                <ExternalLink className="h-3 w-3" />
                                                            </a>
                                                            {cve.cve_id.startsWith('CVE-') && (
                                                                <a
                                                                    href={`https://nvd.nist.gov/vuln/detail/${cve.cve_id}`}
                                                                    target="_blank"
                                                                    rel="noreferrer"
                                                                    className="rounded border border-slate-700/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 hover:border-slate-500 hover:text-slate-200"
                                                                >
                                                                    NVD
                                                                </a>
                                                            )}
                                                            {cve.is_kev && <KevBadge />}
                                                            <SlaDueBadge
                                                                isKev={cve.is_kev}
                                                                kevDueDate={cve.kev_due_date}
                                                                severity={cve.severity}
                                                            />
                                                        </div>
                                                        {(cve.summary || cve.description) && (
                                                            <p className="mt-1 line-clamp-2 max-w-lg text-xs text-slate-400">
                                                                {cve.summary || cve.description}
                                                            </p>
                                                        )}
                                                    </td>

                                                    <td className="px-4 py-3.5 align-top">
                                                        <div className="flex flex-wrap items-center gap-1.5">
                                                            <SeverityBadge
                                                                severity={cve.severity}
                                                            />
                                                            <CvssPill score={cve.cvss_score} />
                                                            <EpssPill
                                                                score={cve.epss_score}
                                                                percentile={cve.epss_percentile}
                                                            />
                                                        </div>
                                                    </td>

                                                    <td className="px-4 py-3.5 align-top">
                                                        <div className="flex flex-wrap gap-1">
                                                            {cve.packages.slice(0, 3).map((pkg) => (
                                                                <span
                                                                    key={pkg}
                                                                    className="rounded bg-slate-800/90 px-1.5 py-0.5 font-mono text-[11px] text-slate-200"
                                                                >
                                                                    {pkg}
                                                                </span>
                                                            ))}
                                                            {cve.packages.length > 3 && (
                                                                <span className="font-mono text-[11px] text-slate-500">
                                                                    +{cve.packages.length - 3}
                                                                </span>
                                                            )}
                                                        </div>
                                                    </td>

                                                    <td className="whitespace-nowrap px-4 py-3.5 align-top">
                                                        <button
                                                            type="button"
                                                            onClick={() =>
                                                                toggleExpand(cve.cve_db_id)
                                                            }
                                                            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-700/80 bg-slate-900 px-2 py-1 font-mono text-xs text-slate-200 hover:border-cyan-500/50 hover:text-cyan-300 cursor-pointer"
                                                        >
                                                            <Layers className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                                                            {cve.affected_servers_count}{' '}
                                                            {cve.affected_servers_count === 1
                                                                ? 'server'
                                                                : 'servers'}
                                                        </button>
                                                        <div className="mt-1 flex flex-wrap gap-1.5 font-mono text-[10px] text-slate-500">
                                                            {cve.open_count > 0 && (
                                                                <span className="text-rose-400">
                                                                    {cve.open_count} open
                                                                </span>
                                                            )}
                                                            {cve.in_progress_count > 0 && (
                                                                <span className="text-cyan-400">
                                                                    {cve.in_progress_count} in prog
                                                                </span>
                                                            )}
                                                            {cve.suppressed_count > 0 && (
                                                                <span className="text-amber-400">
                                                                    {cve.suppressed_count} muted
                                                                </span>
                                                            )}
                                                        </div>
                                                    </td>

                                                    <td className="whitespace-nowrap px-4 py-3.5 align-top text-right">
                                                        <Button
                                                            size="sm"
                                                            variant="outline"
                                                            className="whitespace-nowrap"
                                                            onClick={() =>
                                                                setTriageTarget({
                                                                    mode: 'bulk',
                                                                    endpoint: `/vulnerabilities/cve/${cve.cve_db_id}/bulk-triage`,
                                                                    title: `Bulk Triage ${cve.cve_id}`,
                                                                    subtitle: `Applies to all ${cve.findings_count} finding(s) across ${cve.affected_servers_count} server(s)`,
                                                                    currentStatus: 'open',
                                                                })
                                                            }
                                                        >
                                                            <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" />
                                                            Bulk Triage
                                                        </Button>
                                                    </td>
                                                </tr>

                                                {/* Expanded Affected Servers Sub-Table */}
                                                {isExpanded && (
                                                    <tr className="bg-slate-950/70">
                                                        <td colSpan={6} className="px-6 py-4">
                                                            <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/60">
                                                                <div className="border-b border-slate-800 px-4 py-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                                                                    Affected Servers &amp; Packages
                                                                    ({cve.findings.length})
                                                                </div>
                                                                <table className="w-full text-left text-xs">
                                                                    <thead className="border-b border-slate-800/80 text-[11px] text-slate-500">
                                                                        <tr>
                                                                            <th className="px-4 py-2 font-medium">
                                                                                Server
                                                                            </th>
                                                                            <th className="px-4 py-2 font-medium">
                                                                                Package
                                                                            </th>
                                                                            <th className="px-4 py-2 font-medium">
                                                                                Installed → Fixed
                                                                            </th>
                                                                            <th className="px-4 py-2 font-medium">
                                                                                Triage Status &amp;
                                                                                Notes
                                                                            </th>
                                                                            <th className="px-4 py-2 text-right font-medium">
                                                                                Action
                                                                            </th>
                                                                        </tr>
                                                                    </thead>
                                                                    <tbody className="divide-y divide-slate-800/60">
                                                                        {cve.findings.map((f) => (
                                                                            <tr
                                                                                key={f.id}
                                                                                className={
                                                                                    f.is_suppressed
                                                                                        ? 'opacity-60'
                                                                                        : ''
                                                                                }
                                                                            >
                                                                                <td className="px-4 py-2.5 align-top">
                                                                                    <Link
                                                                                        href={`/servers/${f.server_id}`}
                                                                                        className="font-medium text-cyan-300 hover:underline"
                                                                                    >
                                                                                        {
                                                                                            f.server_name
                                                                                        }
                                                                                    </Link>
                                                                                    <div className="font-mono text-[10px] text-slate-500">
                                                                                        {f.os_distro}{' '}
                                                                                        {
                                                                                            f.os_version
                                                                                        }
                                                                                    </div>
                                                                                </td>
                                                                                <td className="px-4 py-2.5 align-top font-mono text-slate-200">
                                                                                    {f.package_name}
                                                                                </td>
                                                                                <td className="px-4 py-2.5 align-top font-mono">
                                                                                    <div className="flex flex-wrap items-center gap-1">
                                                                                        <span className="rounded bg-rose-500/10 px-1.5 py-0.5 text-rose-300">
                                                                                            {
                                                                                                f.installed_version
                                                                                            }
                                                                                        </span>
                                                                                        <ArrowRight className="h-3 w-3 text-slate-500" />
                                                                                        {f.fixed_version ? (
                                                                                            <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-300">
                                                                                                {
                                                                                                    f.fixed_version
                                                                                                }
                                                                                            </span>
                                                                                        ) : (
                                                                                            <span className="text-slate-500">
                                                                                                No
                                                                                                fix
                                                                                            </span>
                                                                                        )}
                                                                                    </div>
                                                                                </td>
                                                                                <td className="px-4 py-2.5 align-top">
                                                                                    <div className="flex flex-wrap items-center gap-1.5">
                                                                                        <TriageStatusBadge
                                                                                            status={
                                                                                                f.status
                                                                                            }
                                                                                            isSnoozeExpired={
                                                                                                f.is_snooze_expired
                                                                                            }
                                                                                        />
                                                                                        {f.status ===
                                                                                            'open' && (
                                                                                            <span className="font-mono text-[10px] text-slate-500">
                                                                                                Open
                                                                                            </span>
                                                                                        )}
                                                                                        {f.triage_expires_at &&
                                                                                            !f.is_snooze_expired && (
                                                                                                <span className="inline-flex items-center gap-1 font-mono text-[10px] text-amber-400/80">
                                                                                                    <Clock className="h-2.5 w-2.5" />
                                                                                                    until{' '}
                                                                                                    {new Date(
                                                                                                        f.triage_expires_at
                                                                                                    ).toLocaleDateString()}
                                                                                                </span>
                                                                                            )}
                                                                                    </div>
                                                                                    {f.triage_note && (
                                                                                        <p className="mt-1 text-[11px] text-slate-400">
                                                                                            “
                                                                                            {
                                                                                                f.triage_note
                                                                                            }
                                                                                            ”
                                                                                            {f.triaged_by_name && (
                                                                                                <span className="text-slate-500">
                                                                                                    {' '}
                                                                                                    —{' '}
                                                                                                    {
                                                                                                        f.triaged_by_name
                                                                                                    }
                                                                                                </span>
                                                                                            )}
                                                                                        </p>
                                                                                    )}
                                                                                    {!f.triage_note &&
                                                                                        f.detected_at && (
                                                                                            <div className="mt-0.5 text-[10px] text-slate-500">
                                                                                                Detected{' '}
                                                                                                {formatRelativeTime(
                                                                                                    f.detected_at
                                                                                                )}
                                                                                            </div>
                                                                                        )}
                                                                                </td>
                                                                                <td className="px-4 py-2.5 align-top text-right">
                                                                                    <Button
                                                                                        size="sm"
                                                                                        variant="ghost"
                                                                                        onClick={() =>
                                                                                            setTriageTarget(
                                                                                                {
                                                                                                    mode: 'single',
                                                                                                    endpoint: `/vulnerabilities/${f.id}/triage`,
                                                                                                    title: `Triage ${cve.cve_id}`,
                                                                                                    subtitle: `${f.server_name} • ${f.package_name} (${f.installed_version})`,
                                                                                                    currentStatus:
                                                                                                        f.status,
                                                                                                    currentNote:
                                                                                                        f.triage_note,
                                                                                                }
                                                                                            )
                                                                                        }
                                                                                    >
                                                                                        Triage
                                                                                    </Button>
                                                                                </td>
                                                                            </tr>
                                                                        ))}
                                                                    </tbody>
                                                                </table>
                                                            </div>
                                                        </td>
                                                    </tr>
                                                )}
                                            </React.Fragment>
                                        );
                                    })
                                )}
                            </tbody>
                        </table>
                    </div>
                </Card>
            </div>

            <TriageModal target={triageTarget} onClose={() => setTriageTarget(null)} />
        </AppLayout>
    );
}
