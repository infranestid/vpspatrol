import * as React from 'react';
import { cn } from '@/lib/utils';

export const Input = React.forwardRef<
    HTMLInputElement,
    React.InputHTMLAttributes<HTMLInputElement>
>(({ className, ...props }, ref) => (
    <input
        ref={ref}
        className={cn(
            'flex h-9 w-full rounded-lg border border-slate-700/90 bg-slate-950/80 px-3 py-1.5 text-sm text-slate-100',
            'placeholder:text-slate-500 transition-colors',
            'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/50 focus-visible:border-cyan-500/60',
            'disabled:cursor-not-allowed disabled:opacity-50',
            className
        )}
        {...props}
    />
));
Input.displayName = 'Input';
