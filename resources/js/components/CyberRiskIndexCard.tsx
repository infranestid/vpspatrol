import * as React from 'react';
import { ChevronRight, Info } from 'lucide-react';
import { Card } from '@/components/ui/card';
import type { CyberRiskIndexPayload, RiskHistoryPoint } from '@/types';

interface CyberRiskIndexCardProps {
    riskIndex: CyberRiskIndexPayload;
}

type SeriesKey = 'overall' | 'exposure' | 'exploitability' | 'hygiene';

function scoreTone(score: number) {
    if (score >= 70) {
        return {
            text: 'text-rose-400',
            badgeFill: '#f43f5e',
            badgeText: '#ffffff',
            label: 'High risk',
            short: 'High',
        };
    }
    if (score >= 30) {
        return {
            text: 'text-amber-300',
            badgeFill: '#facc15',
            badgeText: '#0f172a',
            label: 'Medium risk',
            short: 'Medium',
        };
    }
    return {
        text: 'text-emerald-400',
        badgeFill: '#22c55e',
        badgeText: '#052e16',
        label: 'Low risk',
        short: 'Low',
    };
}

export function CyberRiskIndexCard({ riskIndex }: CyberRiskIndexCardProps) {
    const [activeSeries, setActiveSeries] = React.useState<SeriesKey>('overall');
    const [showBreakdown, setShowBreakdown] = React.useState(false);
    const [hoveredIndex, setHoveredIndex] = React.useState<number | null>(null);

    const { current, history } = riskIndex;
    const sub = current.subindexes;

    const displayedScore =
        activeSeries === 'overall'
            ? current.overall_score
            : activeSeries === 'exposure'
              ? sub.exposure.score
              : activeSeries === 'exploitability'
                ? sub.exploitability.score
                : sub.hygiene.score;

    const tone = scoreTone(displayedScore);

    // SVG Chart Geometry
    const width = 760;
    const height = 210;
    const padLeft = 36;
    const padRight = 28;
    const padTop = 14;
    const padBottom = 26;
    const plotW = width - padLeft - padRight;
    const plotH = height - padTop - padBottom;

    const yForScore = (val: number) =>
        padTop + plotH - (Math.max(0, Math.min(100, val)) / 100) * plotH;

    const xForIndex = (idx: number) => {
        if (history.length <= 1) return padLeft + plotW;
        return padLeft + (idx / (history.length - 1)) * plotW;
    };

    const getVal = (p: RiskHistoryPoint) => p[activeSeries];

    const polylinePoints = history
        .map((pt, i) => `${xForIndex(i).toFixed(1)},${yForScore(getVal(pt)).toFixed(1)}`)
        .join(' ');

    const lastIdx = Math.max(0, history.length - 1);
    const lastX = xForIndex(lastIdx);
    const lastY = yForScore(displayedScore);

    const y100 = yForScore(100);
    const y70 = yForScore(70);
    const y30 = yForScore(30);
    const y0 = yForScore(0);

    // Choose up to 7 evenly spaced X-axis labels
    const labelStep = Math.max(1, Math.ceil(history.length / 7));

    const hoveredPoint = hoveredIndex !== null ? history[hoveredIndex] : null;

    const categories = [
        {
            key: 'exposure' as const,
            dot: 'bg-purple-400',
            item: sub.exposure,
        },
        {
            key: 'exploitability' as const,
            dot: 'bg-blue-400',
            item: sub.exploitability,
        },
        {
            key: 'hygiene' as const,
            dot: 'bg-pink-400',
            item: sub.hygiene,
        },
    ];

    return (
        <Card className="overflow-hidden border-slate-800/90 bg-slate-900/80">
            {/* Top Category Tabs (Trend Vision One inspired) */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 bg-slate-950/60 px-5">
                <div className="flex flex-wrap items-center gap-1">
                    <button
                        type="button"
                        onClick={() => setActiveSeries('overall')}
                        className={`border-b-2 px-3 py-3 text-xs font-medium transition-colors cursor-pointer ${
                            activeSeries === 'overall'
                                ? 'border-cyan-400 text-white'
                                : 'border-transparent text-slate-400 hover:text-slate-200'
                        }`}
                    >
                        Risk Overview
                    </button>
                    {categories.map(({ key, dot, item }) => (
                        <button
                            key={key}
                            type="button"
                            onClick={() => setActiveSeries(key)}
                            className={`inline-flex items-center gap-2 border-b-2 px-3 py-3 text-xs font-medium transition-colors cursor-pointer ${
                                activeSeries === key
                                    ? 'border-cyan-400 text-white'
                                    : 'border-transparent text-slate-400 hover:text-slate-200'
                            }`}
                        >
                            <span className={`h-2 w-2 rounded-full ${dot}`} />
                            {item.label}
                        </button>
                    ))}
                </div>

                <div className="hidden py-2 font-mono text-[11px] text-slate-500 sm:block">
                    Formula: 45% Exposure + 35% Attack/KEV + 20% Hygiene
                </div>
            </div>

            {/* Main Risk Index Body */}
            <div className="grid gap-6 p-5 lg:grid-cols-12 lg:items-center">
                {/* Left Column: Big Score & Contributing Categories */}
                <div className="space-y-4 lg:col-span-3">
                    <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                        <span>
                            {activeSeries === 'overall'
                                ? 'Cyber Risk Index'
                                : activeSeries === 'exposure'
                                  ? 'Exposure Subindex'
                                  : activeSeries === 'exploitability'
                                    ? 'Attack / KEV Subindex'
                                    : 'Security Hygiene Subindex'}
                        </span>
                        <span
                            title="Composite 0-100 risk index calculated from open CVE severity, CISA KEV active exploitation, and fleet patch hygiene."
                            className="text-slate-500 hover:text-slate-300"
                        >
                            <Info className="h-3.5 w-3.5" />
                        </span>
                    </div>

                    <div className="flex items-baseline gap-2">
                        <span className={`font-mono text-5xl font-bold tracking-tight ${tone.text}`}>
                            {displayedScore.toFixed(1)}
                        </span>
                        <div className="flex flex-col">
                            <span className="font-mono text-xs text-slate-500">/100</span>
                            <span className={`text-xs font-semibold ${tone.text}`}>
                                {tone.label}
                            </span>
                        </div>
                    </div>

                    <button
                        type="button"
                        onClick={() => setShowBreakdown((v) => !v)}
                        className="rounded-md border border-slate-700 bg-slate-950/70 px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-slate-600 hover:text-white cursor-pointer"
                    >
                        {showBreakdown ? 'Hide Subindex Details' : 'Cyber Risk Subindexes'}
                    </button>

                    <div className="border-t border-dashed border-slate-800 pt-3">
                        <div className="mb-2 text-[11px] font-medium text-slate-500">
                            Contributing categories:
                        </div>
                        <div className="space-y-1.5">
                            {categories.map(({ key, dot, item }) => {
                                const cTone = scoreTone(item.score);
                                return (
                                    <button
                                        key={key}
                                        type="button"
                                        onClick={() => setActiveSeries(key)}
                                        className="flex w-full items-center justify-between rounded px-1 py-0.5 text-left text-xs transition-colors hover:bg-slate-800/60 cursor-pointer"
                                    >
                                        <span className="inline-flex items-center gap-2 text-slate-300">
                                            <span className={`h-2 w-2 rounded-full ${dot}`} />
                                            <span>{item.label}:</span>
                                            <span className={`font-semibold ${cTone.text}`}>
                                                {item.level}
                                            </span>
                                        </span>
                                        <span className="inline-flex items-center gap-0.5 font-mono text-[11px] text-slate-500">
                                            {item.score.toFixed(0)}
                                            <ChevronRight className="h-3 w-3" />
                                        </span>
                                    </button>
                                );
                            })}
                        </div>
                    </div>
                </div>

                {/* Right Column: Risk-Zone SVG Trend Chart */}
                <div className="relative lg:col-span-9">
                    {hoveredPoint && (
                        <div className="pointer-events-none absolute left-10 top-1 z-10 rounded-lg border border-slate-700 bg-slate-950/95 px-3 py-2 text-xs shadow-xl">
                            <div className="font-mono font-semibold text-slate-200">
                                {hoveredPoint.date}
                            </div>
                            <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[11px] text-slate-400">
                                <span>
                                    Index:{' '}
                                    <strong className="text-white">
                                        {hoveredPoint.overall.toFixed(1)}
                                    </strong>
                                </span>
                                <span>
                                    Exp: <strong className="text-purple-300">{hoveredPoint.exposure.toFixed(0)}</strong>
                                </span>
                                <span>
                                    KEV: <strong className="text-blue-300">{hoveredPoint.exploitability.toFixed(0)}</strong>
                                </span>
                                <span>
                                    Hyg: <strong className="text-pink-300">{hoveredPoint.hygiene.toFixed(0)}</strong>
                                </span>
                            </div>
                        </div>
                    )}

                    <svg
                        viewBox={`0 0 ${width} ${height}`}
                        className="h-52 w-full select-none overflow-visible"
                        role="img"
                        aria-label="Cyber Risk Index historical trend chart"
                    >
                        <defs>
                            <linearGradient id="zone-high" x1="0" y1="0" x2="1" y2="0">
                                <stop offset="0%" stopColor="#ef4444" stopOpacity="0.02" />
                                <stop offset="55%" stopColor="#ef4444" stopOpacity="0.10" />
                                <stop offset="100%" stopColor="#ef4444" stopOpacity="0.24" />
                            </linearGradient>
                            <linearGradient id="zone-medium" x1="0" y1="0" x2="1" y2="0">
                                <stop offset="0%" stopColor="#eab308" stopOpacity="0.02" />
                                <stop offset="55%" stopColor="#eab308" stopOpacity="0.09" />
                                <stop offset="100%" stopColor="#eab308" stopOpacity="0.22" />
                            </linearGradient>
                            <linearGradient id="zone-low" x1="0" y1="0" x2="1" y2="0">
                                <stop offset="0%" stopColor="#22c55e" stopOpacity="0.02" />
                                <stop offset="55%" stopColor="#22c55e" stopOpacity="0.09" />
                                <stop offset="100%" stopColor="#22c55e" stopOpacity="0.22" />
                            </linearGradient>
                        </defs>

                        {/* 3 Risk Zone Bands (High 70-100, Medium 30-70, Low 0-30) */}
                        <rect x={padLeft} y={y100} width={plotW} height={y70 - y100} fill="url(#zone-high)" />
                        <rect x={padLeft} y={y70} width={plotW} height={y30 - y70} fill="url(#zone-medium)" />
                        <rect x={padLeft} y={y30} width={plotW} height={y0 - y30} fill="url(#zone-low)" />

                        {/* Horizontal Threshold Gridlines & Y Labels */}
                        {[100, 70, 30, 0].map((tick) => {
                            const y = yForScore(tick);
                            return (
                                <g key={tick}>
                                    <line
                                        x1={padLeft}
                                        x2={padLeft + plotW}
                                        y1={y}
                                        y2={y}
                                        stroke="#334155"
                                        strokeOpacity="0.45"
                                        strokeWidth="1"
                                    />
                                    <text
                                        x={padLeft - 8}
                                        y={y + 3.5}
                                        textAnchor="end"
                                        className="fill-slate-500 font-mono text-[10px]"
                                    >
                                        {tick}
                                    </text>
                                </g>
                            );
                        })}

                        {/* Right-edge Colored Risk Axis Bar */}
                        <line x1={padLeft + plotW} x2={padLeft + plotW} y1={y100} y2={y70} stroke="#ef4444" strokeWidth="2" />
                        <line x1={padLeft + plotW} x2={padLeft + plotW} y1={y70} y2={y30} stroke="#eab308" strokeWidth="2" />
                        <line x1={padLeft + plotW} x2={padLeft + plotW} y1={y30} y2={y0} stroke="#22c55e" strokeWidth="2" />

                        {/* Trend Polyline */}
                        <polyline
                            fill="none"
                            stroke="#e2e8f0"
                            strokeWidth="2"
                            strokeLinejoin="round"
                            strokeLinecap="round"
                            points={polylinePoints}
                        />

                        {/* Interactive Hover Targets */}
                        {history.map((pt, idx) => {
                            const cx = xForIndex(idx);
                            const cy = yForScore(getVal(pt));
                            const isHovered = hoveredIndex === idx;
                            return (
                                <g key={pt.date}>
                                    {isHovered && (
                                        <>
                                            <line
                                                x1={cx}
                                                x2={cx}
                                                y1={padTop}
                                                y2={y0}
                                                stroke="#94a3b8"
                                                strokeDasharray="3 3"
                                                strokeWidth="1"
                                            />
                                            <circle
                                                cx={cx}
                                                cy={cy}
                                                r="4.5"
                                                fill="#22d3ee"
                                                stroke="#0f172a"
                                                strokeWidth="2"
                                            />
                                        </>
                                    )}
                                    <circle
                                        cx={cx}
                                        cy={cy}
                                        r="12"
                                        fill="transparent"
                                        className="cursor-pointer"
                                        onMouseEnter={() => setHoveredIndex(idx)}
                                        onMouseLeave={() => setHoveredIndex(null)}
                                    />
                                </g>
                            );
                        })}

                        {/* Latest Score Pill Circle at Right Edge */}
                        <circle
                            cx={lastX}
                            cy={lastY}
                            r="13"
                            fill={tone.badgeFill}
                            stroke="#0f172a"
                            strokeWidth="2.5"
                        />
                        <text
                            x={lastX}
                            y={lastY + 3.5}
                            textAnchor="middle"
                            fill={tone.badgeText}
                            className="font-mono text-[10px] font-bold"
                        >
                            {Math.round(displayedScore)}
                        </text>

                        {/* X-Axis Date Labels */}
                        {history.map((pt, idx) => {
                            if (idx % labelStep !== 0 && idx !== lastIdx) {
                                return null;
                            }
                            return (
                                <text
                                    key={`lbl-${pt.date}`}
                                    x={xForIndex(idx)}
                                    y={height - 6}
                                    textAnchor={idx === lastIdx ? 'end' : 'middle'}
                                    className="fill-slate-500 font-mono text-[10px]"
                                >
                                    {pt.label}
                                </text>
                            );
                        })}
                    </svg>
                </div>
            </div>

            {/* Expandable Subindex Breakdown Drawer */}
            {showBreakdown && (
                <div className="grid gap-3 border-t border-slate-800/80 bg-slate-950/50 p-5 md:grid-cols-3">
                    {categories.map(({ key, dot, item }) => {
                        const cTone = scoreTone(item.score);
                        return (
                            <div
                                key={key}
                                className="rounded-lg border border-slate-800 bg-slate-900/70 p-3.5"
                            >
                                <div className="flex items-center justify-between text-xs">
                                    <span className="inline-flex items-center gap-2 font-semibold text-slate-200">
                                        <span className={`h-2 w-2 rounded-full ${dot}`} />
                                        {item.label}
                                    </span>
                                    <span className="font-mono text-slate-500">
                                        Weight {item.weight}%
                                    </span>
                                </div>
                                <div className="mt-2 flex items-baseline justify-between">
                                    <span className={`font-mono text-xl font-bold ${cTone.text}`}>
                                        {item.score.toFixed(1)}
                                        <span className="text-xs font-normal text-slate-500">
                                            /100
                                        </span>
                                    </span>
                                    <span className={`text-xs font-medium ${cTone.text}`}>
                                        {item.level} risk
                                    </span>
                                </div>
                                <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                                    <div
                                        className="h-full rounded-full transition-all"
                                        style={{
                                            width: `${Math.min(100, item.score)}%`,
                                            backgroundColor: cTone.badgeFill,
                                        }}
                                    />
                                </div>
                                <p className="mt-2 text-[11px] text-slate-400">
                                    {item.description}
                                </p>
                            </div>
                        );
                    })}
                </div>
            )}
        </Card>
    );
}
