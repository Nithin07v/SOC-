import { useState } from 'react';
import { Building2, Lock, Plus, RotateCcw, X } from 'lucide-react';
import { DEFAULT_ORGANIZATION_CONTEXT } from '../data/sampleEmails';
import type { DepartmentOption, OrganizationContext } from '../types/triage';

interface OrganizationContextDrawerProps {
  isOpen: boolean;
  context: OrganizationContext;
  canEditOrgPolicy: boolean;
  onChange: (next: OrganizationContext) => void;
  onClose: () => void;
}

const DEPARTMENTS: DepartmentOption[] = [
  'Finance',
  'HR',
  'IT',
  'Executive',
  'Legal',
  'Sales',
  'General',
];

export function OrganizationContextDrawer({
  isOpen,
  context,
  canEditOrgPolicy,
  onChange,
  onClose,
}: OrganizationContextDrawerProps) {
  const [newVipName, setNewVipName] = useState('');
  const [newVipTitle, setNewVipTitle] = useState('');

  if (!isOpen) return null;

  const handleAddVip = () => {
    if (!canEditOrgPolicy) return;
    const trimmedName = newVipName.trim();
    const trimmedTitle = newVipTitle.trim();
    if (!trimmedName) return;

    onChange({
      ...context,
      vipExecutives: [
        ...context.vipExecutives,
        {
          id: `vip-${Date.now()}`,
          name: trimmedName,
          title: trimmedTitle || 'Executive',
        },
      ],
    });
    setNewVipName('');
    setNewVipTitle('');
  };

  const handleRemoveVip = (id: string) => {
    if (!canEditOrgPolicy) return;
    onChange({
      ...context,
      vipExecutives: context.vipExecutives.filter((v) => v.id !== id),
    });
  };

  return (
    <section
      aria-label="Organization Context Settings"
      className="border-b border-[#1F2937] bg-[#0F1626]"
    >
      <div className="mx-auto max-w-[1600px] px-4 py-5 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[#1F2937]">
          <div className="flex items-center gap-2.5">
            <Building2 className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-slate-100">
                  Organization Context
                </h2>
                {!canEditOrgPolicy && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-[#1F2937] bg-[#111827] px-2.5 py-0.5 font-mono text-[10px] font-semibold text-slate-400">
                    <Lock className="h-3 w-3 text-amber-400" aria-hidden="true" />
                    <span>Read-only · SOC Admin required to edit policy</span>
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400">
                Used to detect lookalike domains, executive display-name spoofing, and department-targeted BEC lures.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {canEditOrgPolicy && (
              <button
                type="button"
                onClick={() => onChange(DEFAULT_ORGANIZATION_CONTEXT)}
                className="inline-flex h-8 items-center gap-1.5 rounded-full border border-[#1F2937] bg-[#111827] px-3 text-xs font-medium text-slate-300 transition-colors hover:border-slate-600 hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap cursor-pointer"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Reset AcmeCorp Defaults</span>
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close Organization Context drawer"
              className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-[#1F2937] bg-[#111827] text-slate-400 transition-colors hover:border-slate-600 hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Domain & Target Department */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-5">
            <div>
              <label
                htmlFor="org-company-domain"
                className="mb-1.5 block text-xs font-semibold text-slate-300"
              >
                Company Domain
              </label>
              <input
                id="org-company-domain"
                type="text"
                value={context.companyDomain}
                disabled={!canEditOrgPolicy}
                onChange={(e) => {
                  if (!canEditOrgPolicy) return;
                  onChange({ ...context, companyDomain: e.target.value });
                }}
                placeholder="e.g. acmecorp.com"
                className="w-full rounded-lg border border-[#1F2937] bg-[#111827] px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-[#06B6D4] focus:outline-none focus:ring-1 focus:ring-[#06B6D4] disabled:cursor-not-allowed disabled:opacity-65"
              />
            </div>

            <div>
              <label
                htmlFor="org-target-dept"
                className="mb-1.5 block text-xs font-semibold text-slate-300"
              >
                Target Department
              </label>
              <select
                id="org-target-dept"
                value={context.targetDepartment}
                onChange={(e) =>
                  onChange({
                    ...context,
                    targetDepartment: e.target.value as DepartmentOption,
                  })
                }
                className="w-full rounded-lg border border-[#1F2937] bg-[#111827] px-3 py-2 text-sm text-slate-100 focus:border-[#06B6D4] focus:outline-none focus:ring-1 focus:ring-[#06B6D4]"
              >
                {DEPARTMENTS.map((dept) => (
                  <option key={dept} value={dept}>
                    {dept}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* VIP Executives List */}
          <div className="lg:col-span-7">
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-300">
                Protected VIP Executives &amp; Titles
              </span>
              <span className="font-mono text-xs tabular-nums text-slate-400">
                {context.vipExecutives.length} monitored
              </span>
            </div>

            <div className="space-y-2.5">
              <div className="flex flex-wrap gap-2">
                {context.vipExecutives.map((vip) => (
                  <div
                    key={vip.id}
                    className="inline-flex items-center gap-2 rounded-lg border border-[#1F2937] bg-[#111827] px-3 py-1.5 text-xs"
                  >
                    <span className="font-semibold text-slate-100">
                      {vip.name}
                    </span>
                    <span className="text-slate-500" aria-hidden="true">
                      ·
                    </span>
                    <span className="text-slate-400">{vip.title}</span>
                    {canEditOrgPolicy && (
                      <button
                        type="button"
                        onClick={() => handleRemoveVip(vip.id)}
                        aria-label={`Remove ${vip.name}`}
                        className="ml-1 rounded p-0.5 text-slate-500 hover:bg-[#1F2937] hover:text-red-400 transition-colors cursor-pointer"
                      >
                        <X className="h-3 w-3" aria-hidden="true" />
                      </button>
                    )}
                  </div>
                ))}
              </div>

              {canEditOrgPolicy && (
                <div className="flex flex-col gap-2 sm:flex-row">
                  <input
                    type="text"
                    value={newVipName}
                    onChange={(e) => setNewVipName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        handleAddVip();
                      }
                    }}
                    placeholder="Executive full name"
                    aria-label="New VIP executive name"
                    className="flex-1 rounded-lg border border-[#1F2937] bg-[#111827] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-[#06B6D4] focus:outline-none focus:ring-1 focus:ring-[#06B6D4]"
                  />
                  <input
                    type="text"
                    value={newVipTitle}
                    onChange={(e) => setNewVipTitle(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        handleAddVip();
                      }
                    }}
                    placeholder="Title (e.g. VP of Finance)"
                    aria-label="New VIP executive title"
                    className="flex-1 rounded-lg border border-[#1F2937] bg-[#111827] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-[#06B6D4] focus:outline-none focus:ring-1 focus:ring-[#06B6D4]"
                  />
                  <button
                    type="button"
                    onClick={handleAddVip}
                    disabled={!newVipName.trim()}
                    className="inline-flex h-8 items-center justify-center gap-1.5 rounded-full border border-cyan-500/40 bg-cyan-500/10 px-4 text-xs font-semibold text-cyan-300 transition-colors hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Add VIP</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
