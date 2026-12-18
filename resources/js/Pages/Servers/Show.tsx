import * as React from 'react';
import { Head, Link, router } from '@inertiajs/react';
import {
    ArrowLeft,
    ArrowRight,
    Clock,
    Cpu,
    Download,
    ExternalLink,
    FileCode2,
    FileText,
    Flame,
    History,
    Lock,
    Package as PackageIcon,
    RefreshCw,
    RotateCw,
    Shield,
    ShieldAlert,
    ShieldCheck,
    SlidersHorizontal,
    Tag,
    Terminal,
    Trash2,
    X,
} from 'lucide-react';
import { AppLayout } from '@/Layouts/AppLayout';
import { AgentScriptPanel } from '@/components/AgentScriptPanel';
import { RemediationPanel } from '@/components/RemediationPanel';
import {
    CvssPill,
    EnvironmentBadge,
    EpssPill,
    KevBadge,
    ServerTagPills,
    SeverityBadge,
    SlaDueBadge,
} from '@/components/SeverityBadges';
import {
    TriageModal,
    TriageStatusBadge,
    type TriageTarget,
} from '@/components/TriageModal';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { formatRelativeTime } from '@/lib/utils';
import type {
    AgentScriptPayload,
    PackageItem,
    RemediationPayload,
    ServerDetail,
    ServerScanItem,
    VulnerabilityItem,
} from '@/types';

interface ServerShowProps {
    server: ServerDetail;
    vulnerabilities: VulnerabilityItem[];
    packages: PackageItem[];
    scans: ServerScanItem[];
    remediation: RemediationPayload;
    agentScript: AgentScriptPayload;
    generatedToken: string | null;
    filters: {
        severity: string;
        status: string;
        kev_only: boolean;
    };
}

export default function ServerShow({
    server,
    vulnerabilities,
    packages,
    scans,
    remediation,
    agentScript,
    generatedToken,
    filters,
}: ServerShowProps) {
    const [activeTab, setActiveTab] = React.useState<'vulns' | 'agent' | 'packages' | 'history'>(
        generatedToken || server.packages_count === 0 ? 'agent' : 'vulns'
    );
    const [scanning, setScanning] = React.useState(false);
    const [triageTarget, setTriageTarget] = React.useState<TriageTarget | null>(null);
    const [editingTags, setEditingTags] = React.useState(false);
    const [envDraft, setEnvDraft] = React.useState(server.environment || 'production');
    const [tagsDraft, setTagsDraft] = React.useState((server.tags ?? []).join(', '));
    const [savingTags, setSavingTags] = React.useState(false);

    const handleSaveTags = (e: React.FormEvent) => {
        e.preventDefault();
        setSavingTags(true);
        router.put(
            `/servers/${server.id}`,
            {
                name: server.name,
                environment: envDraft,
                tags: tagsDraft,
            },
            {
                preserveScroll: true,
                onSuccess: () => setEditingTags(false),
                onFinish: () => setSavingTags(false),
            }
        );
    };

    const applyVulnFilter = (severity: string, kevOnly: boolean, status = filters.status) => {
        router.get(
            `/servers/${server.id}`,
            {
                severity: severity === 'ALL' ? undefined : severity,
                status: status === 'all' ? undefined : status,
                kev_only: kevOnly ? 1 : undefined,
            },
            { preserveState: true, preserveScroll: true, replace: true }
        );
    };

    const handleTriggerScan = () => {
        setScanning(true);
        router.post(
            `/servers/${server.id}/scan`,
            {},
            {
                preserveScroll: true,
                onFinish: () => setScanning(false),
            }
        );
    };

    const handleDeleteServer = () => {
        if (!window.confirm(`Delete server "${server.name}" permanently?`)) {
            return;
        }
        router.delete(`/servers/${server.id}`);
    };

    return (
        <AppLayout>
            <Head title={server.name} />

            <div className="space-y-6">
                {/* Breadcrumb & Header */}
                <div className="space-y-4">
                    <Link
                        href="/"
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-cyan-300"
                    >
                        <ArrowLeft className="h-3.5 w-3.5" />
                        Back to Fleet Overview
                    </Link>

                    <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
                        <div className="space-y-1.5">
                            <div className="flex flex-wrap items-center gap-2.5">
                                <h1 className="text-2xl font-bold tracking-tight text-white">
                                    {server.name}
                                </h1>
                                <EnvironmentBadge environment={server.environment} />
                                <Badge variant={server.is_online ? 'online' : 'offline'}>
                                    <span
                                        className={`h-1.5 w-1.5 rounded-full ${
                                            server.is_online ? 'bg-emerald-400' : 'bg-slate-500'
                                        }`}
                                    />
                                    {server.is_online ? 'Online' : server.status}
                                </Badge>
                                <Badge variant="secondary" className="font-mono uppercase">
                                    Scan: {server.scan_status}
                                </Badge>
                                {server.reboot_required && (
                                    <span className="inline-flex items-center gap-1 rounded border border-amber-500/50 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-amber-300">
                                        <RotateCw className="h-3 w-3" />
                                        Reboot Required
                                    </span>
                                )}
                            </div>

                            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs text-slate-400">
                                <span>Host: {server.hostname || 'pending'}</span>
                                {server.ip_address && <span>IP: {server.ip_address}</span>}
                                <span>
                                    OS:{' '}
                                    {server.os_distro
                                        ? `${server.os_distro} ${server.os_version ?? ''}`
                                        : 'unknown'}
                                </span>
                                {server.kernel_version && (
                                    <span className="inline-flex items-center gap-1">
                                        <Cpu className="h-3 w-3 text-slate-500" />
                                        {server.kernel_version}
                                    </span>
                                )}
                                {server.ecosystem && (
                                    <span className="text-cyan-400/90">
                                        OSV: {server.ecosystem}
                                    </span>
                                )}
                                <span>Last seen: {formatRelativeTime(server.last_seen_at)}</span>
                            </div>
                            <div className="flex flex-wrap items-center gap-2 pt-0.5">
                                <ServerTagPills tags={server.tags} />
                                <button
                                    type="button"
                                    onClick={() => {
                                        setEnvDraft(server.environment || 'production');
                                        setTagsDraft((server.tags ?? []).join(', '));
                                        setEditingTags(true);
                                    }}
                                    className="inline-flex items-center gap-1 rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-400 hover:border-cyan-500/50 hover:text-cyan-300 cursor-pointer"
                                >
                                    <Tag className="h-3 w-3" />
                                    Edit Env / Tags
                                </button>
                            </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                            <Button
                                variant="secondary"
                                size="sm"
                                onClick={handleTriggerScan}
                                disabled={scanning || server.packages_count === 0}
                            >
                                <RefreshCw
                                    className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`}
                                />
                                Re-scan CVEs
                            </Button>
                            <Button
                                variant="outline"
                                size="sm"
                                onClick={() => setActiveTab('agent')}
                            >
                                <Terminal className="h-3.5 w-3.5" />
                                Agent Setup
                            </Button>
                            <a href={`/reports/vulnerabilities.csv?server_id=${server.id}`}>
                                <Button variant="outline" size="sm">
                                    <Download className="h-3.5 w-3.5" />
                                    CSV
                                </Button>
                            </a>
                            <Link href={`/reports/executive?server_id=${server.id}`}>
                                <Button variant="outline" size="sm">
                                    <FileText className="h-3.5 w-3.5" />
                                    PDF Report
                                </Button>
                            </Link>
                            <a href={`/servers/${server.id}/sbom.json`}>
                                <Button
                                    variant="outline"
                                    size="sm"
                                    title="Download CycloneDX 1.5 JSON SBOM"
                                >
                                    <FileCode2 className="h-3.5 w-3.5" />
                                    SBOM (CycloneDX)
                                </Button>
                            </a>
                            <Button
                                variant="ghost"
                                size="sm"
                                className="text-rose-400 hover:bg-rose-500/10 hover:text-rose-300"
                                onClick={handleDeleteServer}
                            >
                                <Trash2 className="h-3.5 w-3.5" />
                                Delete
                            </Button>
                        </div>
                    </div>
                </div>

                {/* Security Hygiene Strip (Reboot, Firewall, SSH Root Login) */}
                {(server.reboot_required ||
                    server.firewall_active !== null ||
                    (server.ssh_root_login && server.ssh_root_login !== 'unknown')) && (
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                        <div
                            className={`flex items-center justify-between rounded-lg border px-4 py-2.5 text-xs ${
                                server.reboot_required
                                    ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
                                    : 'border-slate-800 bg-slate-900/60 text-slate-300'
                            }`}
                        >
                            <span className="flex items-center gap-2 font-medium">
                                <RotateCw className="h-3.5 w-3.5" />
                                Kernel Reboot
                            </span>
                            <span className="font-mono font-semibold">
                                {server.reboot_required ? 'REQUIRED' : 'UP TO DATE'}
                            </span>
                        </div>

                        <div
                            className={`flex items-center justify-between rounded-lg border px-4 py-2.5 text-xs ${
                                server.firewall_active === false
                                    ? 'border-rose-500/40 bg-rose-500/10 text-rose-200'
                                    : server.firewall_active === true
                                      ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200'
                                      : 'border-slate-800 bg-slate-900/60 text-slate-400'
                            }`}
                        >
                            <span className="flex items-center gap-2 font-medium">
                                <Shield className="h-3.5 w-3.5" />
                                Firewall
                                {server.security_hygiene?.firewall_tool &&
                                    server.security_hygiene.firewall_tool !== 'none' && (
                                        <span className="font-mono text-[10px] opacity-75">
                                            ({server.security_hygiene.firewall_tool})
                                        </span>
                                    )}
                            </span>
                            <span className="font-mono font-semibold">
                                {server.firewall_active === true
                                    ? 'ACTIVE'
                                    : server.firewall_active === false
                                      ? 'INACTIVE'
                                      : 'UNKNOWN'}
                            </span>
                        </div>

                        <div
                            className={`flex items-center justify-between rounded-lg border px-4 py-2.5 text-xs ${
                                server.ssh_root_login === 'yes'
                                    ? 'border-rose-500/40 bg-rose-500/10 text-rose-200'
                                    : server.ssh_root_login === 'no' ||
                                        server.ssh_root_login === 'prohibit-password'
                                      ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200'
                                      : 'border-slate-800 bg-slate-900/60 text-slate-400'
                            }`}
                        >
                            <span className="flex items-center gap-2 font-medium">
                                <Lock className="h-3.5 w-3.5" />
                                SSH Root Login
                            </span>
                            <span className="font-mono font-semibold uppercase">
                                {server.ssh_root_login || 'UNKNOWN'}
                            </span>
                        </div>
                    </div>
                )}

                {/* Severity Summary Strip */}
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                    {[
                        {
                            label: 'Exploited (KEV)',
                            value: server.kev_count,
                            tone: 'text-red-300 border-red-500/40 bg-red-950/25',
                        },
                        {
                            label: 'Critical',
                            value: server.critical_count,
                            tone: 'text-rose-300 border-rose-500/30',
                        },
                        {
                            label: 'High',
                            value: server.high_count,
                            tone: 'text-orange-300 border-orange-500/30',
                        },
                        {
                            label: 'Medium',
                            value: server.medium_count,
                            tone: 'text-amber-300 border-amber-500/30',
                        },
                        {
                            label: 'Low',
                            value: server.low_count,
                            tone: 'text-sky-300 border-sky-500/30',
                        },
                    ].map((stat) => (
                        <Card key={stat.label} className={stat.tone}>
                            <CardContent className="p-4">
                                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                                    {stat.label}
                                </div>
                                <div className="mt-1 font-mono text-2xl font-bold">
                                    {stat.value}
                                </div>
                            </CardContent>
                        </Card>
                    ))}
                </div>

                {/* Section Tabs */}
                <div className="flex items-center gap-1 border-b border-slate-800">
                    {(
                        [
                            [
                                'vulns',
                                `Vulnerabilities (${vulnerabilities.length})`,
                                ShieldAlert,
                            ],
                            ['agent', 'Agent Script & Token', Terminal],
                            [
                                'packages',
                                `Installed Packages (${server.packages_count})`,
                                PackageIcon,
                            ],
                            [
                                'history',
                                `Scan History (${scans.length})`,
                                History,
                            ],
                        ] as const
                    ).map(([key, label, Icon]) => (
                        <button
                            key={key}
                            type="button"
                            onClick={() => setActiveTab(key)}
                            className={`inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition-colors cursor-pointer ${
                                activeTab === key
                                    ? 'border-cyan-400 text-cyan-300'
                                    : 'border-transparent text-slate-400 hover:text-slate-200'
                            }`}
                        >
                            <Icon className="h-4 w-4" />
                            {label}
                        </button>
                    ))}
                </div>

                {/* Tab 1: Vulnerabilities Table */}
                {activeTab === 'vulns' && (
                    <div className="space-y-4">
                        <RemediationPanel remediation={remediation} />

                        <Card>
                        <CardHeader className="flex flex-col gap-3 border-b border-slate-800/80 sm:flex-row sm:items-center sm:justify-between">
                            <div className="flex flex-wrap items-center gap-1.5">
                                {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map(
                                    (sev) => (
                                        <button
                                            key={sev}
                                            type="button"
                                            onClick={() => applyVulnFilter(sev, filters.kev_only)}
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
                            </div>

                            <div className="flex flex-wrap items-center gap-2">
                                <select
                                    value={filters.status || 'all'}
                                    onChange={(e) =>
                                        applyVulnFilter(
                                            filters.severity,
                                            filters.kev_only,
                                            e.target.value
                                        )
                                    }
                                    className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                                >
                                    <option value="all">Status: All Non-Fixed</option>
                                    <option value="active">Status: Active Risk</option>
                                    <option value="open">Status: Open</option>
                                    <option value="in_progress">Status: In Progress</option>
                                    <option value="accepted_risk">Status: Accepted Risk</option>
                                    <option value="false_positive">Status: False Positive</option>
                                </select>

                                <button
                                    type="button"
                                    onClick={() =>
                                        applyVulnFilter(filters.severity, !filters.kev_only)
                                    }
                                    className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                                        filters.kev_only
                                            ? 'border-red-500/60 bg-red-600/20 text-red-200'
                                            : 'border-slate-700 bg-slate-900 text-slate-300 hover:border-slate-600'
                                    }`}
                                >
                                    <Flame className="h-3.5 w-3.5 text-red-400" />
                                    Exploited (KEV) Only
                                </button>
                            </div>
                        </CardHeader>

                        <div className="overflow-x-auto">
                            <table className="w-full text-left text-sm">
                                <thead>
                                    <tr className="border-b border-slate-800/80 text-xs uppercase tracking-wider text-slate-400">
                                        <th className="px-5 py-3 font-medium">CVE / Advisory</th>
                                        <th className="px-5 py-3 font-medium">Severity &amp; CVSS</th>
                                        <th className="px-5 py-3 font-medium">Affected Package</th>
                                        <th className="px-5 py-3 font-medium">Version → Fixed</th>
                                        <th className="px-5 py-3 text-right font-medium">Action</th>
                                    </tr>
                                </thead>
                                <tbody className="divide-y divide-slate-800/60">
                                    {vulnerabilities.length === 0 ? (
                                        <tr>
                                            <td
                                                colSpan={5}
                                                className="px-5 py-12 text-center text-slate-400"
                                            >
                                                <ShieldCheck className="mx-auto mb-2 h-8 w-8 text-emerald-500/70" />
                                                <p className="font-medium text-slate-200">
                                                    No matching vulnerabilities found
                                                </p>
                                                <p className="mt-1 text-xs text-slate-500">
                                                    This server is clean for the selected filters.
                                                </p>
                                            </td>
                                        </tr>
                                    ) : (
                                        vulnerabilities.map((vuln) => (
                                            <tr
                                                key={vuln.id}
                                                className={`transition-colors hover:bg-slate-800/40 ${
                                                    vuln.is_suppressed ? 'opacity-60' : ''
                                                }`}
                                            >
                                                <td className="px-5 py-3.5 align-top">
                                                    <div className="flex flex-wrap items-center gap-2">
                                                        <a
                                                            href={
                                                                vuln.cve_id.startsWith('CVE-')
                                                                    ? `https://www.cve.org/CVERecord?id=${vuln.cve_id}`
                                                                    : `https://osv.dev/vulnerability/${vuln.osv_id || vuln.cve_id}`
                                                            }
                                                            target="_blank"
                                                            rel="noreferrer"
                                                            className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-cyan-300 hover:underline"
                                                            title="Open official CVE.org record"
                                                        >
                                                            {vuln.cve_id}
                                                            <ExternalLink className="h-3 w-3" />
                                                        </a>
                                                        {vuln.cve_id.startsWith('CVE-') && (
                                                            <a
                                                                href={`https://nvd.nist.gov/vuln/detail/${vuln.cve_id}`}
                                                                target="_blank"
                                                                rel="noreferrer"
                                                                className="rounded border border-slate-700/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 hover:border-slate-500 hover:text-slate-200"
                                                                title="Open NVD detail"
                                                            >
                                                                NVD
                                                            </a>
                                                        )}
                                                        {vuln.is_kev && <KevBadge />}
                                                        <SlaDueBadge
                                                            isKev={vuln.is_kev}
                                                            kevDueDate={vuln.kev_due_date}
                                                            severity={vuln.severity}
                                                            detectedAt={vuln.detected_at}
                                                            status={vuln.status}
                                                        />
                                                        <TriageStatusBadge
                                                            status={vuln.status}
                                                            isSnoozeExpired={vuln.is_snooze_expired}
                                                        />
                                                        {vuln.triage_expires_at &&
                                                            !vuln.is_snooze_expired && (
                                                                <span className="inline-flex items-center gap-1 font-mono text-[10px] text-amber-400/80">
                                                                    <Clock className="h-2.5 w-2.5" />
                                                                    until{' '}
                                                                    {new Date(
                                                                        vuln.triage_expires_at
                                                                    ).toLocaleDateString()}
                                                                </span>
                                                            )}
                                                    </div>
                                                    {(vuln.summary || vuln.description) && (
                                                        <p className="mt-1 line-clamp-2 max-w-md text-xs text-slate-400">
                                                            {vuln.summary || vuln.description}
                                                        </p>
                                                    )}
                                                    {vuln.triage_note && (
                                                        <p className="mt-1.5 rounded border border-slate-800 bg-slate-950/70 px-2.5 py-1 text-[11px] text-slate-300">
                                                            <span className="font-semibold text-cyan-400">
                                                                Triage Note:
                                                            </span>{' '}
                                                            {vuln.triage_note}
                                                            {vuln.triaged_by_name && (
                                                                <span className="text-slate-500">
                                                                    {' '}
                                                                    — {vuln.triaged_by_name}
                                                                </span>
                                                            )}
                                                        </p>
                                                    )}
                                                </td>
                                                <td className="px-5 py-3.5 align-top">
                                                    <div className="flex flex-wrap items-center gap-1.5">
                                                        <SeverityBadge severity={vuln.severity} />
                                                        <CvssPill score={vuln.cvss_score} />
                                                        <EpssPill
                                                            score={vuln.epss_score}
                                                            percentile={vuln.epss_percentile}
                                                        />
                                                    </div>
                                                </td>
                                                <td className="px-5 py-3.5 align-top font-mono text-xs font-medium text-slate-200">
                                                    {vuln.package_name}
                                                </td>
                                                <td className="px-5 py-3.5 align-top font-mono text-xs">
                                                    <div className="flex flex-wrap items-center gap-1.5">
                                                        <span className="rounded bg-rose-500/10 px-1.5 py-0.5 text-rose-300">
                                                            {vuln.installed_version}
                                                        </span>
                                                        <ArrowRight className="h-3 w-3 text-slate-500" />
                                                        {vuln.fixed_version ? (
                                                            <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-300">
                                                                {vuln.fixed_version}
                                                            </span>
                                                        ) : (
                                                            <span className="text-slate-500">
                                                                No fix yet
                                                            </span>
                                                        )}
                                                    </div>
                                                </td>
                                                <td className="px-5 py-3.5 align-top text-right">
                                                    <Button
                                                        size="sm"
                                                        variant="outline"
                                                        onClick={() =>
                                                            setTriageTarget({
                                                                mode: 'single',
                                                                endpoint: `/servers/${server.id}/vulnerabilities/${vuln.id}`,
                                                                title: `Triage ${vuln.cve_id}`,
                                                                subtitle: `${server.name} • ${vuln.package_name} (${vuln.installed_version})`,
                                                                currentStatus: vuln.status,
                                                                currentNote: vuln.triage_note,
                                                            })
                                                        }
                                                    >
                                                        <SlidersHorizontal className="h-3.5 w-3.5" />
                                                        Triage
                                                    </Button>
                                                </td>
                                            </tr>
                                        ))
                                    )}
                                </tbody>
                            </table>
                        </div>
                        </Card>
                    </div>
                )}

                {/* Tab 2: Agent Script Generator */}
                {activeTab === 'agent' && (
                    <AgentScriptPanel
                        serverId={server.id}
                        agentScript={agentScript}
                        generatedToken={generatedToken}
                    />
                )}

                {/* Tab 3: Installed Packages Snapshot */}
                {activeTab === 'packages' && (
                    <Card>
                        <div className="overflow-x-auto">
                            <table className="w-full text-left text-sm">
                                <thead>
                                    <tr className="border-b border-slate-800/80 text-xs uppercase tracking-wider text-slate-400">
                                        <th className="px-5 py-3 font-medium">Package</th>
                                        <th className="px-5 py-3 font-medium">Installed Version</th>
                                        <th className="px-5 py-3 font-medium">Source Package</th>
                                        <th className="px-5 py-3 font-medium">Arch</th>
                                    </tr>
                                </thead>
                                <tbody className="divide-y divide-slate-800/60 font-mono text-xs">
                                    {packages.length === 0 ? (
                                        <tr>
                                            <td
                                                colSpan={4}
                                                className="px-5 py-10 text-center font-sans text-sm text-slate-400"
                                            >
                                                No packages ingested yet. Run the agent script from
                                                the Agent Setup tab.
                                            </td>
                                        </tr>
                                    ) : (
                                        packages.map((pkg) => (
                                            <tr
                                                key={pkg.id}
                                                className="hover:bg-slate-800/40"
                                            >
                                                <td className="px-5 py-2.5 text-slate-100">
                                                    {pkg.name}
                                                </td>
                                                <td className="px-5 py-2.5 text-cyan-300">
                                                    {pkg.version}
                                                </td>
                                                <td className="px-5 py-2.5 text-slate-400">
                                                    {pkg.source_package || '—'}
                                                </td>
                                                <td className="px-5 py-2.5 text-slate-500">
                                                    {pkg.architecture || '—'}
                                                </td>
                                            </tr>
                                        ))
                                    )}
                                </tbody>
                            </table>
                        </div>
                    </Card>
                )}

                {/* Tab 4: Scan History & Patch Tracking */}
                {activeTab === 'history' && (
                    <div className="space-y-4">
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                            <Card>
                                <CardContent className="p-4">
                                    <div className="text-[11px] uppercase tracking-wider text-slate-400">
                                        Recorded Scans
                                    </div>
                                    <div className="mt-1 font-mono text-2xl font-bold text-white">
                                        {scans.length}
                                    </div>
                                </CardContent>
                            </Card>
                            <Card className="border-emerald-500/30">
                                <CardContent className="p-4">
                                    <div className="text-[11px] uppercase tracking-wider text-slate-400">
                                        Total CVEs Patched / Resolved
                                    </div>
                                    <div className="mt-1 font-mono text-2xl font-bold text-emerald-300">
                                        {scans.reduce((acc, s) => acc + s.resolved_cves_count, 0)}
                                    </div>
                                </CardContent>
                            </Card>
                            <Card>
                                <CardContent className="p-4">
                                    <div className="text-[11px] uppercase tracking-wider text-slate-400">
                                        Avg Scan Duration
                                    </div>
                                    <div className="mt-1 font-mono text-2xl font-bold text-cyan-300">
                                        {scans.length > 0
                                            ? `${Math.round(
                                                  scans.reduce(
                                                      (acc, s) => acc + (s.duration_ms ?? 0),
                                                      0
                                                  ) / scans.length
                                              )} ms`
                                            : '—'}
                                    </div>
                                </CardContent>
                            </Card>
                        </div>

                        <Card>
                            <div className="overflow-x-auto">
                                <table className="w-full text-left text-sm">
                                    <thead>
                                        <tr className="border-b border-slate-800/80 text-xs uppercase tracking-wider text-slate-400">
                                            <th className="px-5 py-3 font-medium">Completed</th>
                                            <th className="px-5 py-3 font-medium">Engine / Status</th>
                                            <th className="px-5 py-3 font-medium">Packages</th>
                                            <th className="px-5 py-3 font-medium">
                                                Patch Delta (New vs Resolved)
                                            </th>
                                            <th className="px-5 py-3 font-medium">Active Snapshot</th>
                                            <th className="px-5 py-3 text-right font-medium">
                                                Duration
                                            </th>
                                        </tr>
                                    </thead>
                                    <tbody className="divide-y divide-slate-800/60 font-mono text-xs">
                                        {scans.length === 0 ? (
                                            <tr>
                                                <td
                                                    colSpan={6}
                                                    className="px-5 py-10 text-center font-sans text-sm text-slate-400"
                                                >
                                                    No scan history recorded yet. Trigger a Re-scan
                                                    or wait for the next agent check-in.
                                                </td>
                                            </tr>
                                        ) : (
                                            scans.map((scan) => (
                                                <tr
                                                    key={scan.id}
                                                    className="hover:bg-slate-800/40"
                                                >
                                                    <td className="px-5 py-3 text-slate-200">
                                                        <div>
                                                            {formatRelativeTime(scan.completed_at)}
                                                        </div>
                                                        {scan.completed_at && (
                                                            <div className="text-[10px] text-slate-500">
                                                                {new Date(
                                                                    scan.completed_at
                                                                ).toLocaleString()}
                                                            </div>
                                                        )}
                                                    </td>
                                                    <td className="px-5 py-3">
                                                        <div className="flex items-center gap-1.5">
                                                            <Badge
                                                                variant={
                                                                    scan.status === 'completed'
                                                                        ? 'online'
                                                                        : 'critical'
                                                                }
                                                            >
                                                                {scan.status}
                                                            </Badge>
                                                            {scan.match_mode && (
                                                                <span className="text-[10px] text-slate-400">
                                                                    {scan.match_mode}
                                                                </span>
                                                            )}
                                                        </div>
                                                        {scan.error_message && (
                                                            <div className="mt-1 font-sans text-[11px] text-rose-400">
                                                                {scan.error_message}
                                                            </div>
                                                        )}
                                                    </td>
                                                    <td className="px-5 py-3 text-slate-300">
                                                        {scan.packages_count.toLocaleString()}
                                                    </td>
                                                    <td className="px-5 py-3">
                                                        <div className="flex flex-wrap items-center gap-1.5">
                                                            {scan.new_cves_count > 0 ? (
                                                                <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-rose-300">
                                                                    +{scan.new_cves_count} new
                                                                </span>
                                                            ) : (
                                                                <span className="text-slate-500">
                                                                    +0 new
                                                                </span>
                                                            )}
                                                            {scan.resolved_cves_count > 0 ? (
                                                                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-300">
                                                                    -{scan.resolved_cves_count}{' '}
                                                                    resolved
                                                                </span>
                                                            ) : (
                                                                <span className="text-slate-500">
                                                                    -0 resolved
                                                                </span>
                                                            )}
                                                        </div>
                                                    </td>
                                                    <td className="px-5 py-3 text-slate-300">
                                                        {scan.total_active_vulns} active
                                                        {scan.kev_count > 0 && (
                                                            <span className="ml-1.5 text-red-400">
                                                                ({scan.kev_count} KEV)
                                                            </span>
                                                        )}
                                                    </td>
                                                    <td className="px-5 py-3 text-right text-slate-400">
                                                        {scan.duration_ms !== null
                                                            ? `${scan.duration_ms} ms`
                                                            : '—'}
                                                    </td>
                                                </tr>
                                            ))
                                        )}
                                    </tbody>
                                </table>
                            </div>
                        </Card>
                    </div>
                )}
            </div>

            <TriageModal target={triageTarget} onClose={() => setTriageTarget(null)} />

            {editingTags && (
                <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
                    <div className="w-full max-w-md rounded-xl border border-slate-800 bg-slate-900 shadow-2xl">
                        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
                            <div className="flex items-center gap-2 text-sm font-semibold text-white">
                                <Tag className="h-4 w-4 text-cyan-400" />
                                Environment &amp; Tags — {server.name}
                            </div>
                            <button
                                type="button"
                                onClick={() => setEditingTags(false)}
                                className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
                            >
                                <X className="h-4 w-4" />
                            </button>
                        </div>
                        <form onSubmit={handleSaveTags} className="space-y-4 p-5">
                            <div className="space-y-1.5">
                                <label className="text-xs font-medium text-slate-300">
                                    Environment
                                </label>
                                <select
                                    value={envDraft}
                                    onChange={(e) => setEnvDraft(e.target.value)}
                                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                                >
                                    <option value="production">Production</option>
                                    <option value="staging">Staging</option>
                                    <option value="development">Development</option>
                                    <option value="testing">Testing</option>
                                </select>
                            </div>
                            <div className="space-y-1.5">
                                <label className="text-xs font-medium text-slate-300">
                                    Tags <span className="text-slate-500">(comma-separated)</span>
                                </label>
                                <input
                                    type="text"
                                    value={tagsDraft}
                                    onChange={(e) => setTagsDraft(e.target.value)}
                                    placeholder="e.g. web, db, dmz, sg-region"
                                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                                />
                            </div>
                            <div className="flex justify-end gap-2 border-t border-slate-800 pt-3">
                                <Button
                                    type="button"
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => setEditingTags(false)}
                                >
                                    Cancel
                                </Button>
                                <Button type="submit" size="sm" disabled={savingTags}>
                                    {savingTags ? 'Saving...' : 'Save Changes'}
                                </Button>
                            </div>
                        </form>
                    </div>
                </div>
            )}
        </AppLayout>
    );
}
