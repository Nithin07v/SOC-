import { useState } from 'react';
import { Check, Copy, Terminal } from 'lucide-react';
import type { SiemQueries } from '../types/triage';

interface SiemQueriesCardProps {
  queries: SiemQueries;
}

type SiemPlatform = 'splunk' | 'sentinel' | 'wazuh';

const SIEM_TABS: Array<{
  id: SiemPlatform;
  label: string;
  schemaHint: string;
  field: keyof SiemQueries;
}> = [
  {
    id: 'splunk',
    label: 'Splunk SPL',
    schemaHint: 'CIM Email / Web Datamodels',
    field: 'splunkSpl',
  },
  {
    id: 'sentinel',
    label: 'Microsoft Sentinel KQL',
    schemaHint: 'EmailEvents & EmailUrlInfo',
    field: 'sentinelKql',
  },
  {
    id: 'wazuh',
    label: 'Wazuh / OpenSearch',
    schemaHint: 'data.* Index Schema',
    field: 'wazuhOpenSearch',
  },
];

export function SiemQueriesCard({ queries }: SiemQueriesCardProps) {
  const [activeTab, setActiveTab] = useState<SiemPlatform>('splunk');
  const [copiedTab, setCopiedTab] = useState<SiemPlatform | null>(null);

  const currentTab = SIEM_TABS.find((t) => t.id === activeTab) ?? SIEM_TABS[0];
  const currentQuery = queries[currentTab.field] || '';

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(currentQuery);
      setCopiedTab(activeTab);
      setTimeout(() => {
        setCopiedTab((prev) => (prev === activeTab ? null : prev));
      }, 1800);
    } catch {
      // Clipboard fallback unavailable
    }
  };

  return (
    <section
      aria-label="Cross-Platform SIEM Threat Hunt Queries"
      className="rounded-xl border border-[#1F2937] bg-[#111827] p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Terminal className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-semibold text-slate-100">
                Cross-Platform SIEM Threat Hunt Queries
              </h3>
              <span className="inline-flex items-center rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-amber-300">
                Unexecuted Analyst Guidance · Review Before Running
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Un-defanged, query-injection-escaped indicators preserved inside non-clickable code blocks. Validate lookback windows and scope before running in production.
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex h-8 items-center gap-1.5 rounded-full border border-cyan-500/40 bg-cyan-500/10 px-3.5 text-xs font-semibold text-cyan-300 transition-colors hover:bg-cyan-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap shrink-0 cursor-pointer"
        >
          {copiedTab === activeTab ? (
            <>
              <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              <span className="text-emerald-300">Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Copy Query</span>
            </>
          )}
        </button>
      </div>

      {/* Platform Tabs */}
      <div
        role="tablist"
        aria-label="SIEM query platform"
        className="mt-4 flex flex-wrap items-center gap-1 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-1"
      >
        {SIEM_TABS.map((tab) => {
          const isActive = tab.id === activeTab;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={isActive}
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex flex-1 items-center justify-center rounded-md px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                isActive
                  ? 'border border-[#1F2937] bg-[#111827] text-cyan-300'
                  : 'border border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* Query Code Block */}
      <div className="mt-3 rounded-lg border border-[#1F2937] bg-[#0B0F19]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1F2937] px-3.5 py-2 text-[11px] text-slate-400">
          <span className="font-medium text-slate-300">{currentTab.label}</span>
          <span className="font-mono text-amber-300/90">
            Read-Only Template · Not Executed Automatically
          </span>
          <span className="font-mono text-slate-500">{currentTab.schemaHint}</span>
        </div>
        <pre className="max-h-72 overflow-x-auto p-4 font-mono text-xs leading-relaxed text-cyan-100 select-all">
          <code>{currentQuery}</code>
        </pre>
      </div>
    </section>
  );
}
