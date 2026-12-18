import * as React from 'react';
import { cn } from '@/lib/utils';

export type BadgeVariant =
    | 'default'
    | 'secondary'
    | 'critical'
    | 'high'
    | 'medium'
    | 'low'
    | 'kev'
    | 'online'
    | 'offline'
    | 'clean';

const badgeVariants: Record<BadgeVariant, string> = {
    default: 'bg-slate-800 text-slate-200 border-slate-700',
    secondary: 'bg-slate-900 text-slate-400 border-slate-800',
    critical: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
    high: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
    medium: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    low: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
    kev: 'bg-red-600/25 text-red-200 border-red-500/60 shadow-[0_0_12px_rgba(239,68,68,0.25)] font-semibold',
    online: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
    offline: 'bg-slate-800/80 text-slate-400 border-slate-700',
    clean: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
};

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
    variant?: BadgeVariant;
}

export function Badge({ className, variant = 'default', ...props }: BadgeProps) {
    return (
        <span
            className={cn(
                'inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium tracking-tight',
                badgeVariants[variant],
                className
            )}
            {...props}
        />
    );
}
