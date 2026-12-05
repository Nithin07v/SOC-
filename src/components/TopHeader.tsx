import { useEffect, useRef, useState } from 'react';
import {
  Building2,
  ChevronDown,
  Clock,
  FileWarning,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { SAMPLE_EMAIL_PRESETS } from '../data/sampleEmails';
import type {
  SampleEmailPreset,
  TriageHistoryItem,
  VerdictType,
} from '../types/triage';

interface TopHeaderProps {
  orgDrawerOpen: boolean;
  onToggleOrgDrawer: () => void;
  companyDomain: string;
  onSelectSample: (preset: SampleEmailPreset) => void;
  history: TriageHistoryItem[];
  activeReportId?: string;
  onSelectHistoryItem: (item: TriageHistoryItem) => void;
  onDeleteHistoryItem: (id: string) => void;
  onClearHistory: () => void;
}

const VERDICT_TEXT_CLASS: Record<VerdictType, string> = {
  MALICIOUS: 'text-red-400',
  SUSPICIOUS_BEC: 'text-amber-400',
  SPAM: 'text-blue-400',
  BENIGN: 'text-emerald-400',
};

const VERDICT_LABEL: Record<VerdictType, string> = {
  MALICIOUS: 'Malicious',
  SUSPICIOUS_BEC: 'Suspicious BEC',
  SPAM: 'Spam',
  BENIGN: 'Benign',
};

export function TopHeader({
  orgDrawerOpen,
  onToggleOrgDrawer,
  companyDomain,
  onSelectSample,
  history,
  activeReportId,
  onSelectHistoryItem,
  onDeleteHistoryItem,
  onClearHistory,
}: TopHeaderProps) {
  const [samplesOpen, setSamplesOpen] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const samplesRef = useRef<HTMLDivElement>(null);
  const historyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (
        samplesRef.current &&
        !samplesRef.current.contains(event.target as Node)
      ) {
        setSamplesOpen(false);
      }
      if (
        historyRef.current &&
        !historyRef.current.contains(event.target as Node)
      ) {
        setHistoryOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setSamplesOpen(false);
        setHistoryOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, []);

  return (
    <header className="sticky top-0 z-40 h-16 border-b border-[#1F2937] bg-[#0B0F19]/95 backdrop-blur-md">
      <div className="mx-auto flex h-full max-w-[1600px] items-center justify-between gap-4 px-4 sm:px-6">
        {/* Zone 1: Brand Title */}
        <div className="flex min-w-0 items-center gap-3 shrink-0">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
            <ShieldAlert className="h-5 w-5" aria-hidden="true" />
          </div>
          <h1 className="truncate text-base font-bold tracking-tight text-slate-100 sm:text-lg whitespace-nowrap">
            SOC Phishing &amp; BEC Triage Copilot
          </h1>
        </div>

        {/* Zone 2: Operational Controls */}
        <div className="flex items-center gap-2.5 sm:gap-3 shrink-0">
          {/* Load Sample Phish Dropdown */}
          <div className="relative" ref={samplesRef}>
            <button
              type="button"
              onClick={() => {
                setSamplesOpen((prev) => !prev);
                setHistoryOpen(false);
              }}
              aria-expanded={samplesOpen}
              aria-haspopup="menu"
              className="inline-flex h-10 items-center gap-2 rounded-full border border-[#1F2937] bg-[#111827] px-4 text-xs font-semibold text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileWarning className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
              <span>Load Sample Phish</span>
              <ChevronDown
                className={`h-3.5 w-3.5 text-slate-400 transition-transform duration-150 ${
                  samplesOpen ? 'rotate-180' : ''
                }`}
                aria-hidden="true"
              />
            </button>

            {samplesOpen && (
              <div
                role="menu"
                className="absolute right-0 mt-2 w-80 sm:w-96 rounded-xl border border-[#1F2937] bg-[#111827] p-2 shadow-2xl shadow-black/60"
              >
                <div className="px-3 py-2 text-xs font-medium text-slate-400">
                  Select a realistic incident preset to populate headers and body
                </div>
                <div className="divide-y divide-[#1F2937]">
                  {SAMPLE_EMAIL_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        onSelectSample(preset);
                        setSamplesOpen(false);
                      }}
                      className="flex w-full flex-col items-start gap-1 rounded-lg px-3 py-2.5 text-left transition-colors hover:bg-[#1A2234] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] cursor-pointer"
                    >
                      <div className="flex w-full items-center justify-between gap-2">
                        <span className="text-sm font-semibold text-slate-100">
                          {preset.name}
                        </span>
                        <span className="text-xs font-medium text-cyan-400 whitespace-nowrap">
                          {preset.category}
                        </span>
                      </div>
                      <p className="text-xs leading-relaxed text-slate-400">
                        {preset.shortDescription}
                      </p>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Recent Cases Popover */}
          <div className="relative" ref={historyRef}>
            <button
              type="button"
              onClick={() => {
                setHistoryOpen((prev) => !prev);
                setSamplesOpen(false);
              }}
              aria-expanded={historyOpen}
              className="inline-flex h-10 items-center gap-2 rounded-full border border-[#1F2937] bg-[#111827] px-3.5 text-xs font-semibold text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Clock className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              <span className="hidden sm:inline">Recent Cases</span>
              <span className="font-mono tabular-nums text-cyan-400">
                {history.length}
              </span>
            </button>

            {historyOpen && (
              <div className="absolute right-0 mt-2 w-80 sm:w-96 rounded-xl border border-[#1F2937] bg-[#111827] p-2 shadow-2xl shadow-black/60">
                <div className="flex items-center justify-between px-3 py-2 border-b border-[#1F2937]">
                  <span className="text-xs font-semibold text-slate-200">
                    Saved Triage History
                  </span>
                  {history.length > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        onClearHistory();
                        setHistoryOpen(false);
                      }}
                      className="text-xs font-medium text-slate-400 hover:text-red-400 transition-colors cursor-pointer"
                    >
                      Clear All
                    </button>
                  )}
                </div>

                {history.length === 0 ? (
                  <div className="px-3 py-6 text-center text-xs text-slate-400">
                    Completed triage reports are saved locally here for quick recall.
                  </div>
                ) : (
                  <div className="max-h-80 overflow-y-auto divide-y divide-[#1F2937]">
                    {history.map((item) => {
                      const isActive = item.id === activeReportId;
                      return (
                        <div
                          key={item.id}
                          className={`flex items-start justify-between gap-2 rounded-lg px-3 py-2.5 transition-colors ${
                            isActive ? 'bg-cyan-500/10' : 'hover:bg-[#1A2234]'
                          }`}
                        >
                          <button
                            type="button"
                            onClick={() => {
                              onSelectHistoryItem(item);
                              setHistoryOpen(false);
                            }}
                            className="flex min-w-0 flex-1 flex-col items-start gap-1 text-left cursor-pointer"
                          >
                            <span className="w-full truncate text-xs font-semibold text-slate-100">
                              {item.label}
                            </span>
                            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400">
                              <span className={`font-semibold ${VERDICT_TEXT_CLASS[item.verdict]}`}>
                                {VERDICT_LABEL[item.verdict]}
                              </span>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono tabular-nums">
                                {item.confidenceScore}%
                              </span>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono">
                                {item.techniqueId}
                              </span>
                            </div>
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteHistoryItem(item.id)}
                            aria-label={`Remove ${item.label} from history`}
                            className="mt-0.5 rounded-md p-1 text-slate-500 hover:bg-[#1F2937] hover:text-red-400 transition-colors cursor-pointer"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Organization Context Drawer Toggle */}
          <button
            type="button"
            onClick={onToggleOrgDrawer}
            aria-expanded={orgDrawerOpen}
            className={`inline-flex h-10 items-center gap-2 rounded-full border px-4 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap shrink-0 cursor-pointer ${
              orgDrawerOpen
                ? 'border-[#06B6D4] bg-cyan-500/15 text-cyan-300'
                : 'border-[#1F2937] bg-[#111827] text-slate-200 hover:border-cyan-500/50 hover:text-cyan-300'
            }`}
          >
            <Building2 className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
            <span className="hidden md:inline">Organization Context</span>
            <span className="md:hidden">Org Context</span>
            <span className="hidden xl:inline font-mono text-[11px] text-slate-400">
              {companyDomain}
            </span>
          </button>
        </div>
      </div>
    </header>
  );
}
