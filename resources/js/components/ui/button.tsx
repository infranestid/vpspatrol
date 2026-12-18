import * as React from 'react';
import { cn } from '@/lib/utils';

type ButtonVariant = 'default' | 'secondary' | 'outline' | 'ghost' | 'destructive';
type ButtonSize = 'default' | 'sm' | 'lg' | 'icon';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
    variant?: ButtonVariant;
    size?: ButtonSize;
}

const variantClasses: Record<ButtonVariant, string> = {
    default:
        'bg-cyan-500 text-slate-950 font-semibold hover:bg-cyan-400 shadow-sm shadow-cyan-500/20',
    secondary:
        'bg-slate-800 text-slate-100 hover:bg-slate-700 border border-slate-700/80',
    outline:
        'border border-slate-700 bg-transparent text-slate-200 hover:bg-slate-800/80 hover:text-white',
    ghost: 'bg-transparent text-slate-300 hover:bg-slate-800/70 hover:text-white',
    destructive:
        'bg-rose-600/90 text-white hover:bg-rose-500 shadow-sm shadow-rose-500/20',
};

const sizeClasses: Record<ButtonSize, string> = {
    default: 'h-9 px-4 py-2 text-sm',
    sm: 'h-8 px-3 text-xs',
    lg: 'h-10 px-5 text-sm',
    icon: 'h-9 w-9 p-0',
};

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
    ({ className, variant = 'default', size = 'default', type = 'button', ...props }, ref) => (
        <button
            ref={ref}
            type={type}
            className={cn(
                'inline-flex items-center justify-center gap-2 rounded-lg font-medium transition-colors cursor-pointer',
                'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/60',
                'disabled:pointer-events-none disabled:opacity-50',
                variantClasses[variant],
                sizeClasses[size],
                className
            )}
            {...props}
        />
    )
);
Button.displayName = 'Button';
