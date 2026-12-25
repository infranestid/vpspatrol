import { Flame, ShieldCheck } from 'lucide-react';
import { Badge, type BadgeVariant } from '@/components/ui/badge';
import type { SeverityLevel } from '@/types';

export function SeverityBadge({ severity }: { severity: SeverityLevel | string }) {
    const upper = severity.toUpperCase();
    const variant: BadgeVariant =
        upper === 'CRITICAL'
            ? 'critical'
            : upper === 'HIGH'
              ? 'high'
              : upper === 'MEDIUM'
                ? 'medium'
                : upper === 'LOW'
                  ? 'low'
                  : 'secondary';

    return <Badge variant={variant}>{upper}</Badge>;
}

export function KevBadge() {
    return (
        <Badge variant="kev" title="Listed in CISA Known Exploited Vulnerabilities (KEV) Catalog">
            <Flame className="h-3 w-3 text-red-400" />
            Exploited (KEV)
        </Badge>
    );
}

export function SlaDueBadge({
    isKev,
    kevDueDate,
    severity,
    detectedAt,
    status,
}: {
    isKev?: boolean;
    kevDueDate?: string | null;
    severity?: string;
    detectedAt?: string | null;
    status?: string;
}) {
    if (status && ['accepted_risk', 'ignored', 'false_positive', 'fixed'].includes(status)) {
        return null;
    }

    const nowMs = Date.now();

    if (isKev && kevDueDate) {
        const dueMs = new Date(`${kevDueDate}T23:59:59Z`).getTime();
        if (!Number.isNaN(dueMs)) {
            const diffDays = Math.ceil((dueMs - nowMs) / 86_400_000);
            if (diffDays < 0) {
                return (
                    <span
                        title={`CISA KEV remediation due date was ${kevDueDate}`}
                        className="inline-flex items-center rounded border border-red-500/60 bg-red-600/20 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-red-200"
                    >
                        KEV OVERDUE {Math.abs(diffDays)}d
                    </span>
                );
            }
            if (diffDays <= 14) {
                return (
                    <span
                        title={`CISA KEV remediation due on ${kevDueDate}`}
                        className="inline-flex items-center rounded border border-amber-500/50 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-200"
                    >
                        KEV DUE {diffDays}d
                    </span>
                );
            }
        }
    }

    if (severity?.toUpperCase() === 'CRITICAL' && detectedAt) {
        const detectedMs = new Date(detectedAt).getTime();
        if (!Number.isNaN(detectedMs)) {
            const ageDays = Math.floor((nowMs - detectedMs) / 86_400_000);
            if (ageDays >= 7) {
                return (
                    <span
                        title={`Open Critical CVE for ${ageDays} days (exceeds 7-day SLA)`}
                        className="inline-flex items-center rounded border border-rose-500/45 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-300"
                    >
                        SLA &gt;7d ({ageDays}d)
                    </span>
                );
            }
        }
    }

    return null;
}

export function CvssPill({ score }: { score: number | null }) {
    if (score === null || score === undefined) {
        return <span className="font-mono text-xs text-slate-500">N/A</span>;
    }

    const color =
        score >= 9.0
            ? 'text-rose-300 bg-rose-500/15 border-rose-500/40'
            : score >= 7.0
              ? 'text-orange-300 bg-orange-500/15 border-orange-500/40'
              : score >= 4.0
                ? 'text-amber-300 bg-amber-500/15 border-amber-500/40'
                : 'text-sky-300 bg-sky-500/15 border-sky-500/40';

    return (
        <span
            className={`inline-flex items-center justify-center rounded border px-2 py-0.5 font-mono text-xs font-semibold ${color}`}
        >
            {score.toFixed(1)}
        </span>
    );
}

export function EpssPill({
    score,
    percentile,
}: {
    score?: number | null;
    percentile?: number | null;
}) {
    if (score === null || score === undefined) {
        return null;
    }

    const pct = score * 100;
    const topPct =
        percentile !== null && percentile !== undefined
            ? Math.max(0.1, (1 - percentile) * 100).toFixed(1)
            : null;

    const color =
        pct >= 70
            ? 'text-red-300 bg-red-500/15 border-red-500/45'
            : pct >= 30
              ? 'text-orange-300 bg-orange-500/15 border-orange-500/40'
              : pct >= 10
                ? 'text-amber-300 bg-amber-500/15 border-amber-500/35'
                : 'text-slate-300 bg-slate-800/80 border-slate-700';

    const title = topPct
        ? `EPSS: ${pct.toFixed(2)}% probability of exploitation in 30 days (Top ${topPct}% of all CVEs)`
        : `EPSS: ${pct.toFixed(2)}% probability of exploitation in 30 days`;

    return (
        <span
            title={title}
            className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${color}`}
        >
            EPSS {pct >= 10 ? pct.toFixed(1) : pct.toFixed(2)}%
        </span>
    );
}

export function EnvironmentBadge({ environment }: { environment?: string | null }) {
    const env = (environment || 'production').toLowerCase();

    const style =
        env === 'production'
            ? 'border-rose-500/40 bg-rose-500/10 text-rose-300'
            : env === 'staging'
              ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
              : env === 'development'
                ? 'border-sky-500/40 bg-sky-500/10 text-sky-300'
                : 'border-slate-600 bg-slate-800/80 text-slate-300';

    const label =
        env === 'production'
            ? 'PROD'
            : env === 'staging'
              ? 'STAGING'
              : env === 'development'
                ? 'DEV'
                : env.toUpperCase();

    return (
        <span
            className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide ${style}`}
        >
            {label}
        </span>
    );
}

export function ServerTagPills({ tags }: { tags?: string[] | null }) {
    if (!tags || tags.length === 0) {
        return null;
    }

    return (
        <div className="mt-1 flex flex-wrap items-center gap-1">
            {tags.slice(0, 5).map((tag) => (
                <span
                    key={tag}
                    className="rounded bg-slate-800/90 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300/90"
                >
                    #{tag}
                </span>
            ))}
            {tags.length > 5 && (
                <span className="font-mono text-[10px] text-slate-500">
                    +{tags.length - 5}
                </span>
            )}
        </div>
    );
}

export function ServerCveBreakdown({
    critical,
    high,
    medium,
    low,
    kev,
}: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    kev: number;
}) {
    const total = critical + high + medium + low;

    if (total === 0) {
        return (
            <Badge variant="clean">
                <ShieldCheck className="h-3 w-3" />
                Clean
            </Badge>
        );
    }

    return (
        <div className="flex flex-nowrap items-center gap-1.5 whitespace-nowrap font-mono">
            {kev > 0 && (
                <Badge variant="kev" title={`${kev} CISA KEV exploited vulnerabilities`}>
                    <Flame className="h-3 w-3 text-red-400" />
                    {kev} KEV
                </Badge>
            )}
            {critical > 0 && <Badge variant="critical">C:{critical}</Badge>}
            {high > 0 && <Badge variant="high">H:{high}</Badge>}
            {medium > 0 && <Badge variant="medium">M:{medium}</Badge>}
            {low > 0 && <Badge variant="low">L:{low}</Badge>}
        </div>
    );
}
