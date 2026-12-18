import { Head, Link, usePage } from '@inertiajs/react';
import { ArrowLeft, Download, Printer, ShieldAlert } from 'lucide-react';
import { Button } from '@/components/ui/button';
import type { CyberRiskIndexPayload, RemediationPayload, SharedPageProps } from '@/types';

interface ReportServerRow {
    id: number;
    name: string;
    hostname: string | null;
    os: string;
    kernel_version: string | null;
    is_online: boolean;
    packages_count: number;
    kev_count: number;
    critical_count: number;
    high_count: number;
    medium_count: number;
    low_count: number;
}

interface ReportFindingRow {
    id: number;
    server_name: string;
    cve_id: string;
    severity: string;
    cvss_score: number | null;
    is_kev: boolean;
    package_name: string;
    installed_version: string;
    fixed_version: string | null;
}

interface ExecutiveReportProps {
    generatedAt: string;
    scope: {
        type: 'fleet' | 'server';
        id: number | null;
        label: string;
    };
    riskCurrent: CyberRiskIndexPayload['current'];
    servers: ReportServerRow[];
    topFindings: ReportFindingRow[];
    remediation: RemediationPayload | null;
}

export default function ExecutiveReport({
    generatedAt,
    scope,
    riskCurrent,
    servers,
    topFindings,
    remediation,
}: ExecutiveReportProps) {
    const { props } = usePage<SharedPageProps>();
    const appName = props.appName || 'VPSPatrol';

    const csvUrl =
        scope.type === 'server' && scope.id
            ? `/reports/vulnerabilities.csv?server_id=${scope.id}`
            : '/reports/vulnerabilities.csv';

    const backUrl = scope.type === 'server' && scope.id ? `/servers/${scope.id}` : '/';

    const riskBadgeColor =
        riskCurrent.overall_score >= 70
            ? 'text-rose-700 bg-rose-50 border-rose-300'
            : riskCurrent.overall_score >= 30
              ? 'text-amber-700 bg-amber-50 border-amber-300'
              : 'text-emerald-700 bg-emerald-50 border-emerald-300';

    return (
        <div className="min-h-screen bg-slate-950 pb-12 text-slate-900 print:bg-white print:pb-0">
            <Head title={`Audit Report — ${scope.label}`} />

            {/* Top Action Bar (Hidden when printing to PDF) */}
            <div className="sticky top-0 z-20 border-b border-slate-800 bg-slate-950/95 px-4 py-3 backdrop-blur print:hidden">
                <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3">
                    <Link
                        href={backUrl}
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300 hover:text-cyan-300"
                    >
                        <ArrowLeft className="h-3.5 w-3.5" />
                        Back to {scope.type === 'server' ? scope.label : 'Dashboard'}
                    </Link>

                    <div className="flex items-center gap-2">
                        <a href={csvUrl}>
                            <Button size="sm" variant="secondary">
                                <Download className="h-3.5 w-3.5" />
                                Download CSV
                            </Button>
                        </a>
                        <Button size="sm" onClick={() => window.print()}>
                            <Printer className="h-3.5 w-3.5" />
                            Print / Save as PDF
                        </Button>
                    </div>
                </div>
            </div>

            {/* Printable White Paper Container */}
            <div className="mx-auto mt-6 max-w-5xl rounded-xl bg-white p-8 shadow-2xl print:mt-0 print:max-w-none print:rounded-none print:p-4 print:shadow-none">
                {/* Report Header */}
                <div className="flex flex-wrap items-start justify-between gap-4 border-b-2 border-slate-900 pb-5">
                    <div>
                        <div className="flex items-center gap-2 text-slate-900">
                            <ShieldAlert className="h-6 w-6 text-cyan-700" />
                            <span className="text-xl font-bold tracking-tight">{appName}</span>
                        </div>
                        <h1 className="mt-1 text-2xl font-bold text-slate-900">
                            Executive Vulnerability &amp; Risk Audit Report
                        </h1>
                        <p className="mt-1 text-sm text-slate-600">
                            Scope: <strong>{scope.label}</strong>
                        </p>
                    </div>
                    <div className="text-right font-mono text-xs text-slate-600">
                        <div>Generated: {generatedAt}</div>
                        <div>Sources: OSV.dev • CISA KEV • NVD • CVE.org</div>
                        <div>Classification: Internal DevSecOps Audit</div>
                    </div>
                </div>

                {/* Cyber Risk Index & KPI Summary */}
                <div className="mt-6 grid gap-4 sm:grid-cols-4">
                    <div className={`rounded-lg border p-4 ${riskBadgeColor}`}>
                        <div className="text-[11px] font-semibold uppercase tracking-wider">
                            Cyber Risk Index
                        </div>
                        <div className="mt-1 font-mono text-3xl font-bold">
                            {riskCurrent.overall_score.toFixed(1)}
                            <span className="text-sm font-normal">/100</span>
                        </div>
                        <div className="text-xs font-semibold">{riskCurrent.level} Risk</div>
                    </div>

                    <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                            Servers Audited
                        </div>
                        <div className="mt-1 font-mono text-3xl font-bold text-slate-900">
                            {servers.length}
                        </div>
                        <div className="text-xs text-slate-600">
                            {riskCurrent.vulnerable_servers} vulnerable in fleet
                        </div>
                    </div>

                    <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                            Open CVEs (Fleet)
                        </div>
                        <div className="mt-1 font-mono text-3xl font-bold text-slate-900">
                            {riskCurrent.open_cves}
                        </div>
                        <div className="text-xs text-slate-600">Active unpatched findings</div>
                    </div>

                    <div className="rounded-lg border border-red-200 bg-red-50 p-4">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-red-700">
                            CISA KEV (Exploited)
                        </div>
                        <div className="mt-1 font-mono text-3xl font-bold text-red-700">
                            {riskCurrent.kev_findings}
                        </div>
                        <div className="text-xs text-red-600">Immediate patch priority</div>
                    </div>
                </div>

                {/* Subindex Breakdown */}
                <div className="mt-4 grid gap-3 sm:grid-cols-3">
                    {Object.values(riskCurrent.subindexes).map((sub) => (
                        <div
                            key={sub.key}
                            className="flex items-center justify-between rounded-lg border border-slate-200 px-3.5 py-2.5 text-xs"
                        >
                            <div>
                                <div className="font-semibold text-slate-800">
                                    {sub.label} ({sub.weight}%)
                                </div>
                                <div className="text-[11px] text-slate-500">{sub.description}</div>
                            </div>
                            <div className="text-right font-mono">
                                <div className="text-sm font-bold text-slate-900">
                                    {sub.score.toFixed(1)}
                                </div>
                                <div className="text-[10px] uppercase text-slate-500">
                                    {sub.level}
                                </div>
                            </div>
                        </div>
                    ))}
                </div>

                {/* Server Posture Summary Table */}
                <div className="mt-8">
                    <h2 className="text-sm font-bold uppercase tracking-wider text-slate-800">
                        1. Server Security Posture
                    </h2>
                    <table className="mt-2 w-full border-collapse text-left text-xs">
                        <thead>
                            <tr className="border-b-2 border-slate-300 bg-slate-100 text-slate-700">
                                <th className="px-3 py-2 font-semibold">Server</th>
                                <th className="px-3 py-2 font-semibold">OS / Kernel</th>
                                <th className="px-3 py-2 text-right font-semibold">Pkgs</th>
                                <th className="px-3 py-2 text-right font-semibold text-red-700">
                                    KEV
                                </th>
                                <th className="px-3 py-2 text-right font-semibold text-rose-700">
                                    Crit
                                </th>
                                <th className="px-3 py-2 text-right font-semibold text-orange-700">
                                    High
                                </th>
                                <th className="px-3 py-2 text-right font-semibold text-amber-700">
                                    Med
                                </th>
                                <th className="px-3 py-2 text-right font-semibold text-sky-700">
                                    Low
                                </th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200">
                            {servers.map((s) => (
                                <tr key={s.id}>
                                    <td className="px-3 py-2">
                                        <div className="font-semibold text-slate-900">{s.name}</div>
                                        <div className="font-mono text-[10px] text-slate-500">
                                            {s.hostname || 'pending'}
                                        </div>
                                    </td>
                                    <td className="px-3 py-2">
                                        <div className="capitalize text-slate-800">
                                            {s.os || '—'}
                                        </div>
                                        <div className="font-mono text-[10px] text-slate-500">
                                            {s.kernel_version || ''}
                                        </div>
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono">
                                        {s.packages_count}
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono font-bold text-red-700">
                                        {s.kev_count}
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono font-bold text-rose-700">
                                        {s.critical_count}
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono text-orange-700">
                                        {s.high_count}
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono text-amber-700">
                                        {s.medium_count}
                                    </td>
                                    <td className="px-3 py-2 text-right font-mono text-sky-700">
                                        {s.low_count}
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>

                {/* Remediation Command (Single Server Scope) */}
                {remediation?.commands.all.bash && (
                    <div className="mt-8 rounded-lg border border-slate-300 bg-slate-50 p-4">
                        <h2 className="text-xs font-bold uppercase tracking-wider text-slate-800">
                            Recommended Remediation Command ({remediation.package_manager})
                        </h2>
                        <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-slate-900 p-3 font-mono text-[11px] text-emerald-300">
                            {remediation.commands.all.bash}
                        </pre>
                    </div>
                )}

                {/* Priority Findings Table */}
                <div className="mt-8">
                    <h2 className="text-sm font-bold uppercase tracking-wider text-slate-800">
                        2. Top Priority Open Vulnerabilities ({topFindings.length})
                    </h2>
                    <table className="mt-2 w-full border-collapse text-left text-xs">
                        <thead>
                            <tr className="border-b-2 border-slate-300 bg-slate-100 text-slate-700">
                                <th className="px-3 py-2 font-semibold">CVE ID</th>
                                <th className="px-3 py-2 font-semibold">Server</th>
                                <th className="px-3 py-2 font-semibold">Severity / CVSS</th>
                                <th className="px-3 py-2 font-semibold">Package</th>
                                <th className="px-3 py-2 font-semibold">Installed → Fixed</th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 font-mono text-[11px]">
                            {topFindings.length === 0 ? (
                                <tr>
                                    <td
                                        colSpan={5}
                                        className="px-3 py-6 text-center font-sans text-slate-500"
                                    >
                                        No open vulnerabilities detected.
                                    </td>
                                </tr>
                            ) : (
                                topFindings.map((f) => (
                                    <tr key={f.id}>
                                        <td className="px-3 py-1.5 font-semibold text-slate-900">
                                            {f.cve_id}
                                            {f.is_kev && (
                                                <span className="ml-1.5 rounded bg-red-600 px-1.5 py-0.5 text-[9px] font-bold text-white">
                                                    KEV
                                                </span>
                                            )}
                                        </td>
                                        <td className="px-3 py-1.5 font-sans text-slate-700">
                                            {f.server_name}
                                        </td>
                                        <td className="px-3 py-1.5">
                                            <span className="font-bold">{f.severity}</span>{' '}
                                            {f.cvss_score !== null
                                                ? `(${f.cvss_score.toFixed(1)})`
                                                : ''}
                                        </td>
                                        <td className="px-3 py-1.5 text-slate-800">
                                            {f.package_name}
                                        </td>
                                        <td className="px-3 py-1.5 text-slate-600">
                                            {f.installed_version} →{' '}
                                            <strong className="text-emerald-700">
                                                {f.fixed_version || 'Unfixed'}
                                            </strong>
                                        </td>
                                    </tr>
                                ))
                            )}
                        </tbody>
                    </table>
                </div>

                <div className="mt-8 border-t border-slate-200 pt-3 text-center font-mono text-[10px] text-slate-400">
                    Generated by {appName} • End of Audit Report
                </div>
            </div>
        </div>
    );
}
