import * as React from 'react';
import { useForm } from '@inertiajs/react';
import { Server, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';

interface AddServerModalProps {
    open: boolean;
    onClose: () => void;
}

export function AddServerModal({ open, onClose }: AddServerModalProps) {
    const { data, setData, post, processing, errors, reset } = useForm({
        name: '',
        environment: 'production',
        tags: '',
        hostname: '',
        ip_address: '',
    });

    if (!open) return null;

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        post('/servers', {
            onSuccess: () => {
                reset();
                onClose();
            },
        });
    };

    return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs">
            <div className="w-full max-w-md rounded-xl border border-slate-800 bg-slate-900 shadow-2xl">
                <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
                    <div className="flex items-center gap-2.5">
                        <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
                            <Server className="h-4 w-4" />
                        </div>
                        <div>
                            <h2 className="text-sm font-semibold text-white">Register New VPS</h2>
                            <p className="text-xs text-slate-400">
                                Generates a dedicated Sanctum API token automatically.
                            </p>
                        </div>
                    </div>
                    <button
                        type="button"
                        onClick={onClose}
                        className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                    >
                        <X className="h-4 w-4" />
                    </button>
                </div>

                <form onSubmit={handleSubmit} className="space-y-4 p-5">
                    <div className="space-y-1.5">
                        <label className="text-xs font-medium text-slate-300">
                            Server Name <span className="text-rose-400">*</span>
                        </label>
                        <Input
                            value={data.name}
                            onChange={(e) => setData('name', e.target.value)}
                            placeholder="e.g. prod-api-sg-01"
                            required
                            autoFocus
                        />
                        {errors.name && (
                            <p className="text-xs text-rose-400">{errors.name}</p>
                        )}
                    </div>

                    <div className="grid grid-cols-2 gap-3">
                        <div className="space-y-1.5">
                            <label className="text-xs font-medium text-slate-300">
                                Environment
                            </label>
                            <select
                                value={data.environment}
                                onChange={(e) => setData('environment', e.target.value)}
                                className="flex h-9 w-full rounded-lg border border-slate-700/90 bg-slate-950/80 px-3 text-sm text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/50"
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
                            <Input
                                value={data.tags}
                                onChange={(e) => setData('tags', e.target.value)}
                                placeholder="web, db, dmz"
                            />
                        </div>
                    </div>

                    <div className="space-y-1.5">
                        <label className="text-xs font-medium text-slate-300">
                            Hostname <span className="text-slate-500">(optional, auto-filled by agent)</span>
                        </label>
                        <Input
                            value={data.hostname}
                            onChange={(e) => setData('hostname', e.target.value)}
                            placeholder="e.g. prod-api-01.internal"
                        />
                        {errors.hostname && (
                            <p className="text-xs text-rose-400">{errors.hostname}</p>
                        )}
                    </div>

                    <div className="space-y-1.5">
                        <label className="text-xs font-medium text-slate-300">
                            IP Address <span className="text-slate-500">(optional)</span>
                        </label>
                        <Input
                            value={data.ip_address}
                            onChange={(e) => setData('ip_address', e.target.value)}
                            placeholder="e.g. 203.0.113.42"
                        />
                        {errors.ip_address && (
                            <p className="text-xs text-rose-400">{errors.ip_address}</p>
                        )}
                    </div>

                    <div className="flex items-center justify-end gap-2 pt-2">
                        <Button variant="ghost" onClick={onClose}>
                            Cancel
                        </Button>
                        <Button type="submit" disabled={processing}>
                            {processing ? 'Creating...' : 'Create & Generate Token'}
                        </Button>
                    </div>
                </form>
            </div>
        </div>
    );
}
