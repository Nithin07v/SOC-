import { useEffect, useRef, useState } from 'react';
import {
  Building2,
  ChevronDown,
  Clock,
  FileWarning,
  LogOut,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserCheck,
} from 'lucide-react';
import { SAMPLE_EMAIL_PRESETS } from '../data/sampleEmails';
import {
  ROLE_METADATA,
  hasPermission,
  type AuthUser,
  type UserRole,
} from '../types/auth';
import type {
  SampleEmailPreset,
  TriageHistoryItem,
  VerdictType,
} from '../types/triage';

interface TopHeaderProps {
  currentUser: AuthUser;
  isDemoMode?: boolean;
  orgDrawerOpen: boolean;
  onToggleOrgDrawer: () => void;
  adminDrawerOpen: boolean;
  onToggleAdminDrawer: () => void;
  onSignOut: () => void;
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
  INCONCLUSIVE: 'text-purple-400',
};

const VERDICT_LABEL: Record<VerdictType, string> = {
  MALICIOUS: 'Malicious',
  SUSPICIOUS_BEC: 'Suspicious BEC',
  SPAM: 'Spam',
  BENIGN: 'Benign',
  INCONCLUSIVE: 'Inconclusive',
};

const ROLE_BADGE_CLASS: Record<UserRole, string> = {
  tier1_analyst: 'text-cyan-300',
  tier2_responder: 'text-amber-300',
  soc_admin: 'text-emerald-300',
};

export function TopHeader({
  currentUser,
  isDemoMode = false,
  orgDrawerOpen,
  onToggleOrgDrawer,
  adminDrawerOpen,
  onToggleAdminDrawer,
  onSignOut,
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
  const [accountOpen, setAccountOpen] = useState(false);
  const samplesRef = useRef<HTMLDivElement>(null);
  const historyRef = useRef<HTMLDivElement>(null);
  const accountRef = useRef<HTMLDivElement>(null);

  const canManageUsers = hasPermission(currentUser, 'users:manage');
  const roleMeta = ROLE_METADATA[currentUser.role];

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
      if (
        accountRef.current &&
        !accountRef.current.contains(event.target as Node)
      ) {
        setAccountOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setSamplesOpen(false);
        setHistoryOpen(false);
        setAccountOpen(false);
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
      <div className="mx-auto flex h-full max-w-[1600px] items-center justify-between gap-3 px-4 sm:px-6">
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
        <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
          {/* Load Sample Phish Dropdown */}
          <div className="relative" ref={samplesRef}>
            <button
              type="button"
              onClick={() => {
                setSamplesOpen((prev) => !prev);
                setHistoryOpen(false);
                setAccountOpen(false);
              }}
              aria-expanded={samplesOpen}
              aria-haspopup="menu"
              className="inline-flex h-10 items-center gap-2 rounded-full border border-[#1F2937] bg-[#111827] px-3.5 text-xs font-semibold text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileWarning className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
              <span className="hidden lg:inline">Load Sample Phish</span>
              <span className="lg:hidden">Samples</span>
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
                setAccountOpen(false);
              }}
              aria-expanded={historyOpen}
              className="inline-flex h-10 items-center gap-2 rounded-full border border-[#1F2937] bg-[#111827] px-3.5 text-xs font-semibold text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Clock className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              <span className="hidden xl:inline">Recent Cases</span>
              <span className="font-mono tabular-nums text-cyan-400">
                {history.length}
              </span>
            </button>

            {historyOpen && (
              <div className="absolute right-0 mt-2 w-80 sm:w-96 rounded-xl border border-[#1F2937] bg-[#111827] p-2 shadow-2xl shadow-black/60">
                <div className="flex items-center justify-between px-3 py-2 border-b border-[#1F2937]">
                  <span className="text-xs font-semibold text-slate-200">
                    Your Triage History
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
                    Completed triage reports for your account are saved locally here.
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
            className={`inline-flex h-10 items-center gap-2 rounded-full border px-3.5 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap shrink-0 cursor-pointer ${
              orgDrawerOpen
                ? 'border-[#06B6D4] bg-cyan-500/15 text-cyan-300'
                : 'border-[#1F2937] bg-[#111827] text-slate-200 hover:border-cyan-500/50 hover:text-cyan-300'
            }`}
          >
            <Building2 className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
            <span className="hidden md:inline">Org Context</span>
            <span className="hidden 2xl:inline font-mono text-[11px] text-slate-400">
              {companyDomain}
            </span>
          </button>

          {/* SOC Admin Access Governance Toggle (Admin only) */}
          {canManageUsers && (
            <button
              type="button"
              onClick={onToggleAdminDrawer}
              aria-expanded={adminDrawerOpen}
              className={`inline-flex h-10 items-center gap-2 rounded-full border px-3.5 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap shrink-0 cursor-pointer ${
                adminDrawerOpen
                  ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-300'
                  : 'border-[#1F2937] bg-[#111827] text-slate-200 hover:border-emerald-500/50 hover:text-emerald-300'
              }`}
            >
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              <span className="hidden md:inline">Access Control</span>
            </button>
          )}

          {/* Authenticated Analyst Profile & Role Menu */}
          <div className="relative" ref={accountRef}>
            <button
              type="button"
              onClick={() => {
                setAccountOpen((prev) => !prev);
                setSamplesOpen(false);
                setHistoryOpen(false);
              }}
              aria-expanded={accountOpen}
              aria-haspopup="menu"
              className="inline-flex h-10 items-center gap-2 rounded-full border border-[#1F2937] bg-[#111827] px-3.5 text-xs font-semibold text-slate-200 transition-colors hover:border-cyan-500/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <UserCheck className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
              <span className={`font-mono text-[11px] font-bold ${isDemoMode ? 'text-cyan-300' : ROLE_BADGE_CLASS[currentUser.role]}`}>
                {isDemoMode ? 'Demo · Read-Only' : roleMeta.shortLabel}
              </span>
              <ChevronDown
                className={`h-3.5 w-3.5 text-slate-400 transition-transform duration-150 ${
                  accountOpen ? 'rotate-180' : ''
                }`}
                aria-hidden="true"
              />
            </button>

            {accountOpen && (
              <div
                role="menu"
                className="absolute right-0 mt-2 w-72 rounded-xl border border-[#1F2937] bg-[#111827] p-3 shadow-2xl shadow-black/60"
              >
                <div className="border-b border-[#1F2937] pb-3">
                  <p className="text-xs font-bold text-slate-100 truncate">
                    {currentUser.fullName}
                  </p>
                  <p className="mt-0.5 font-mono text-[11px] text-slate-400 truncate">
                    {currentUser.email}
                  </p>
                  <p className={`mt-1.5 font-mono text-[11px] font-semibold ${ROLE_BADGE_CLASS[currentUser.role]}`}>
                    {roleMeta.label}
                  </p>
                </div>

                <div className="py-2.5 border-b border-[#1F2937]">
                  <p className="text-[11px] font-semibold text-slate-400">
                    Active Clearance Scope
                  </p>
                  <ul className="mt-1.5 space-y-1 text-[11px] text-slate-300">
                    {roleMeta.capabilities.map((cap) => (
                      <li key={cap} className="flex items-start gap-1.5">
                        <span
                          className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400"
                          aria-hidden="true"
                        />
                        <span>{cap}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="pt-2.5">
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setAccountOpen(false);
                      onSignOut();
                    }}
                    className="inline-flex h-9 w-full items-center justify-center gap-2 rounded-full border border-red-500/35 bg-red-500/10 px-3 text-xs font-semibold text-red-300 transition-colors hover:bg-red-500/20 cursor-pointer"
                  >
                    <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{isDemoMode ? 'Exit Demo & Sign In' : 'Sign Out'}</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </header>
  );
}
