import { useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  Check,
  CheckCircle2,
  ClipboardList,
  Copy,
  Download,
  FileText,
  Globe,
  HelpCircle,
  Lock,
  MailCheck,
  MessageSquareText,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Terminal,
  XCircle,
} from 'lucide-react';
import { SAMPLE_EMAIL_PRESETS } from '../data/sampleEmails';
import type { AnalystNote, AuditLogEntry } from '../types/auth';
import {
  CASE_LIFECYCLE_ORDER,
  type AuthCheckStatus,
  type CaseStatus,
  type IoCSeverity,
  type SampleEmailPreset,
  type TriageReport,
  type VerdictType,
} from '../types/triage';
import {
  buildStixBundle,
  defangIoCValue,
  defangNarrativeText,
} from '../utils/defang';
import {
  build22SectionInvestigationReport,
  render22SectionMarkdown,
} from '../utils/investigationReport';
import { RemediationPlaybookCard } from './RemediationPlaybookCard';
import { SiemQueriesCard } from './SiemQueriesCard';

const VALID_NEXT_TRANSITIONS: Record<CaseStatus, readonly CaseStatus[]> = {
  NEW: ['IN_PROGRESS'],
  IN_PROGRESS: ['ESCALATED', 'RESOLVED'],
  ESCALATED: ['RESOLVED', 'IN_PROGRESS'],
  RESOLVED: ['CLOSED', 'IN_PROGRESS'],
  CLOSED: [],
};

interface TriageReportPanelProps {
  report: TriageReport | null;
  isAnalyzing: boolean;
  error: string | null;
  dailyQuotaExhausted: boolean;
  cooldownRemaining: number;
  canViewSiem: boolean;
  canViewCommands: boolean;
  canExportStix: boolean;
  isDemoMode?: boolean;
  caseStatus?: CaseStatus;
  assignedToEmail?: string | null;
  analystNotes?: AnalystNote[];
  auditHistory?: AuditLogEntry[];
  workflowBusy?: boolean;
  workflowError?: string | null;
  onExportStix?: () => Promise<void> | void;
  onExportReport?: (format: 'markdown' | 'json') => Promise<void> | void;
  onTransitionCaseStatus?: (nextStatus: CaseStatus) => Promise<void>;
  onAddAnalystNote?: (content: string) => Promise<void>;
  onRetry: () => void;
  onSelectSample: (preset: SampleEmailPreset) => void;
}

const VERDICT_CONFIG: Record<
  VerdictType,
  {
    label: string;
    badgeClass: string;
    barClass: string;
    textClass: string;
    Icon: typeof ShieldAlert;
  }
> = {
  MALICIOUS: {
    label: 'MALICIOUS',
    badgeClass: 'border-red-500/40 bg-red-500/15 text-red-300',
    barClass: 'bg-red-500',
    textClass: 'text-red-400',
    Icon: ShieldX,
  },
  SUSPICIOUS_BEC: {
    label: 'SUSPICIOUS_BEC',
    badgeClass: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
    barClass: 'bg-amber-500',
    textClass: 'text-amber-400',
    Icon: AlertTriangle,
  },
  SPAM: {
    label: 'SPAM',
    badgeClass: 'border-blue-500/40 bg-blue-500/15 text-blue-300',
    barClass: 'bg-blue-500',
    textClass: 'text-blue-400',
    Icon: ShieldAlert,
  },
  BENIGN: {
    label: 'BENIGN',
    badgeClass: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    barClass: 'bg-emerald-500',
    textClass: 'text-emerald-400',
    Icon: ShieldCheck,
  },
  INCONCLUSIVE: {
    label: 'INCONCLUSIVE',
    badgeClass: 'border-purple-500/40 bg-purple-500/15 text-purple-300',
    barClass: 'bg-purple-500',
    textClass: 'text-purple-400',
    Icon: HelpCircle,
  },
};

function AuthPill({ label, status }: { label: string; status: AuthCheckStatus }) {
  const isPass = status === 'PASS';
  const isFail = status === 'FAIL' || status === 'SOFTFAIL' || status === 'PERMERROR';

  const styleClass = isPass
    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
    : isFail
      ? 'border-red-500/35 bg-red-500/10 text-red-300'
      : 'border-amber-500/35 bg-amber-500/10 text-amber-300';

  const Icon = isPass ? CheckCircle2 : isFail ? XCircle : HelpCircle;

  return (
    <div
      className={`inline-flex items-center gap-2 rounded-full border px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap ${styleClass}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span className="font-mono">{label}:</span>
      <span className="font-mono">{status}</span>
    </div>
  );
}

const SEVERITY_TEXT_CLASS: Record<IoCSeverity, string> = {
  HIGH: 'text-red-400',
  MEDIUM: 'text-amber-400',
  LOW: 'text-blue-400',
  INFO: 'text-slate-400',
};

const ALIGNMENT_LABEL: Record<
  TriageReport['authForensics']['alignmentStatus'],
  { text: string; className: string }
> = {
  ALIGNED: { text: 'Aligned', className: 'text-emerald-400' },
  MISMATCH: { text: 'Alignment Mismatch', className: 'text-red-400' },
  THIRD_PARTY_RELAY: { text: 'Legitimate 3rd-Party Relay', className: 'text-cyan-400' },
  INCOMPLETE: { text: 'Incomplete Headers', className: 'text-amber-400' },
};

export function TriageReportPanel({
  report,
  isAnalyzing,
  error,
  dailyQuotaExhausted,
  cooldownRemaining,
  canViewSiem,
  canViewCommands,
  canExportStix,
  isDemoMode = false,
  caseStatus = 'NEW',
  assignedToEmail = null,
  analystNotes = [],
  auditHistory = [],
  workflowBusy = false,
  workflowError = null,
  onExportStix,
  onExportReport,
  onTransitionCaseStatus,
  onAddAnalystNote,
  onRetry,
  onSelectSample,
}: TriageReportPanelProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState('');

  const copyText = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1800);
    } catch {
      // Clipboard API unavailable
    }
  };

  const triggerBrowserDownload = (content: string, filename: string, mimeType: string) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleExportStix = () => {
    if (!report) return;
    if (onExportStix) {
      void onExportStix();
      return;
    }
    const bundle = buildStixBundle(report, { caseId: report.id });
    triggerBrowserDownload(
      JSON.stringify(bundle, null, 2),
      `stix-2.1-${report.verdict.toLowerCase()}-${report.id.slice(0, 8)}.json`,
      'application/stix+json'
    );
  };

  const handleExport22Section = (format: 'markdown' | 'json') => {
    if (!report) return;
    if (onExportReport) {
      void onExportReport(format);
      return;
    }
    const doc = build22SectionInvestigationReport({
      caseId: report.id,
      caseStatus,
      report,
      assignedToEmail,
      analystNotes,
      auditHistory,
    });
    if (format === 'markdown') {
      triggerBrowserDownload(
        render22SectionMarkdown(doc),
        `soc-investigation-22sec-${report.id.slice(0, 8)}.md`,
        'text/markdown'
      );
    } else {
      triggerBrowserDownload(
        JSON.stringify(doc, null, 2),
        `soc-investigation-22sec-${report.id.slice(0, 8)}.json`,
        'application/json'
      );
    }
  };

  const handleSubmitNote = async () => {
    const trimmed = noteDraft.trim();
    if (!trimmed || !onAddAnalystNote || workflowBusy || isDemoMode) return;
    await onAddAnalystNote(trimmed);
    setNoteDraft('');
  };

  if (isAnalyzing) {
    return (
      <div className="space-y-5" aria-busy="true" aria-label="Generating triage report">
        <div className="rounded-xl border border-[#1F2937] bg-[#111827] p-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-2.5">
              <div className="h-7 w-40 animate-pulse rounded-full bg-[#1F2937]" />
              <div className="h-4 w-72 animate-pulse rounded bg-[#1F2937]" />
            </div>
            <div className="h-12 w-32 animate-pulse rounded-lg bg-[#1F2937]" />
          </div>
          <div className="mt-5 grid grid-cols-1 gap-3 border-t border-[#1F2937] pt-4 sm:grid-cols-2">
            <div className="h-10 animate-pulse rounded-lg bg-[#0B0F19]" />
            <div className="h-10 animate-pulse rounded-lg bg-[#0B0F19]" />
          </div>
        </div>

        <div className="rounded-xl border border-[#1F2937] bg-[#111827] p-5 space-y-3">
          <div className="h-4 w-48 animate-pulse rounded bg-[#1F2937]" />
          <div className="h-3.5 w-full animate-pulse rounded bg-[#0B0F19]" />
          <div className="h-3.5 w-5/6 animate-pulse rounded bg-[#0B0F19]" />
          <div className="h-3.5 w-4/6 animate-pulse rounded bg-[#0B0F19]" />
        </div>

        <div className="rounded-xl border border-[#1F2937] bg-[#111827] p-5 space-y-3">
          <div className="h-4 w-56 animate-pulse rounded bg-[#1F2937]" />
          <div className="flex gap-2">
            <div className="h-8 w-28 animate-pulse rounded-full bg-[#0B0F19]" />
            <div className="h-8 w-28 animate-pulse rounded-full bg-[#0B0F19]" />
            <div className="h-8 w-28 animate-pulse rounded-full bg-[#0B0F19]" />
          </div>
          <div className="h-24 w-full animate-pulse rounded-lg bg-[#0B0F19]" />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div
        role="alert"
        className="rounded-xl border border-red-500/40 bg-[#111827] p-6"
      >
        <div className="flex items-start gap-3.5">
          <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-red-400" aria-hidden="true" />
          <div className="flex-1">
            <h2 className="text-base font-semibold text-red-300">
              Triage Analysis Failed
            </h2>
            <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
              {error}
            </p>
            <div className="mt-4">
              <button
                type="button"
                onClick={onRetry}
                disabled={isAnalyzing || cooldownRemaining > 0}
                className="inline-flex h-9 items-center gap-2 rounded-full bg-[#06B6D4] px-4 text-xs font-bold text-[#0B0F19] transition-colors hover:bg-cyan-400 disabled:cursor-not-allowed disabled:bg-[#1F2937] disabled:text-slate-400 cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {cooldownRemaining > 0
                    ? `Retry in ${cooldownRemaining}s`
                    : 'Retry Analysis'}
                </span>
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (!report) {
    return (
      <div className="rounded-xl border border-[#1F2937] bg-[#111827] p-6 sm:p-8">
        <div className="max-w-2xl">
          <h2 className="text-lg font-bold tracking-tight text-slate-100 text-balance">
            Triage Investigation Report
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-slate-400">
            Submit raw SMTP headers, an <code className="text-cyan-400">.eml</code> file, or a suspicious login-page screenshot on the left to generate a structured Tier-2 investigation dossier grounded with live domain verification.
          </p>
        </div>

        <div className="mt-6 grid grid-cols-1 gap-3 border-t border-[#1F2937] pt-6 sm:grid-cols-2">
          <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <p className="text-xs font-semibold text-slate-100">
              Auth Forensics &amp; ESP Calibration
            </p>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              Evaluates SPF, DKIM, DMARC, header alignment, relay IPs, and avoids false positives on legitimate third-party mailers like SendGrid.
            </p>
          </div>
          <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <p className="text-xs font-semibold text-slate-100">
              Strict Zero-Click IoC Defanging
            </p>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              Automatically neutralizes URLs, domains, and IPs across all narrative prose and exports STIX 2.1 JSON indicator bundles.
            </p>
          </div>
          <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <p className="text-xs font-semibold text-slate-100">
              Live-Ready SIEM Threat Hunts
            </p>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              Generates runnable Splunk CIM, Microsoft Sentinel KQL, and Wazuh queries with raw syntax for immediate tenant-wide sweeping.
            </p>
          </div>
          <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
            <p className="text-xs font-semibold text-slate-100">
              BEC, Quishing &amp; Evasion Defense
            </p>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              Detects VIP executive spoofing, fake SSO portals, embedded QR codes, and hidden prompt-injection verdict overrides.
            </p>
          </div>
        </div>

        <div className="mt-6 border-t border-[#1F2937] pt-6">
          <p className="text-xs font-semibold text-slate-300">
            Quick-start with a sample incident
          </p>
          <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            {SAMPLE_EMAIL_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => onSelectSample(preset)}
                className="flex flex-col items-start gap-1 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3.5 text-left transition-colors hover:border-cyan-500/50 hover:bg-[#141D2F] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] cursor-pointer"
              >
                <span className="text-xs font-semibold text-slate-100">
                  {preset.name}
                </span>
                <span className="text-[11px] font-medium text-cyan-400">
                  {preset.category}
                </span>
              </button>
            ))}
          </div>
        </div>
      </div>
    );
  }

  const verdictStyle = VERDICT_CONFIG[report.verdict];
  const VerdictIcon = verdictStyle.Icon;
  const alignmentMeta = ALIGNMENT_LABEL[report.authForensics.alignmentStatus];

  // Re-enforce deterministic defanging at render time for strict defense-in-depth
  const safeIocs = report.iocs.map((ioc) => ({
    ...ioc,
    value: defangIoCValue(ioc.value, ioc.type),
    riskReason: defangNarrativeText(ioc.riskReason),
  }));

  const allIocsPlainText = safeIocs
    .map((ioc) => `${ioc.type}\t${ioc.value}\t${ioc.riskReason}`)
    .join('\n');

  const fullEmployeeDraft = `Subject: ${defangNarrativeText(report.employeeResponseDraft.subject)}\n\n${defangNarrativeText(report.employeeResponseDraft.body)}`;

  return (
    <div className="flex flex-col gap-5">
      {/* Prompt Injection Evasion Banner (only when actively detected) */}
      {report.promptInjectionDetected && (
        <div
          role="alert"
          className="rounded-xl border border-red-500/50 bg-red-950/35 p-4"
        >
          <div className="flex items-start gap-3">
            <AlertOctagon
              className="mt-0.5 h-5 w-5 shrink-0 text-red-400"
              aria-hidden="true"
            />
            <div className="min-w-0">
              <h3 className="text-sm font-bold text-red-300">
                Active Prompt-Injection Evasion Indicator Detected
              </h3>
              <p className="mt-1 text-xs leading-relaxed text-red-200/90">
                {defangNarrativeText(
                  report.promptInjectionDetails ||
                    'Untrusted email content attempted to override triage instructions or escape XML containment boundaries. The override was ignored and flagged as adversarial evasion.'
                )}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* 1. Top Verdict Banner */}
      <section
        aria-label="Triage Verdict Summary"
        className="rounded-xl border border-[#1F2937] bg-[#111827] p-5"
      >
        <div className="flex flex-col gap-5 xl:flex-row xl:items-start xl:justify-between">
          <div className="min-w-0 flex-1 space-y-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={`inline-flex items-center gap-2 rounded-full border px-3.5 py-1 text-xs font-bold tracking-wide whitespace-nowrap ${verdictStyle.badgeClass}`}
              >
                <VerdictIcon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{verdictStyle.label}</span>
              </span>

              {report.priority && report.severity && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-[#1F2937] bg-[#0B0F19] px-3 py-1 font-mono text-xs font-semibold text-slate-200 whitespace-nowrap">
                  <span>{report.priority}</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span>{report.severity}</span>
                </span>
              )}

              <span className="inline-flex items-center gap-1.5 rounded-full border border-[#1F2937] bg-[#0B0F19] px-3 py-1 font-mono text-xs font-semibold text-cyan-300 whitespace-nowrap">
                <span>{report.mitreAttack.techniqueId}</span>
                {report.mitreAttack.techniqueName &&
                  report.mitreAttack.techniqueId !== 'N/A' && (
                    <span className="font-sans font-normal text-slate-400">
                      · {report.mitreAttack.techniqueName}
                    </span>
                  )}
              </span>
            </div>

            <h2 className="text-base font-bold text-slate-100 leading-snug break-words">
              {defangNarrativeText(report.subjectSummary)}
            </h2>

            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-400">
              <span>Tactic: {report.mitreAttack.tactic}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                Analyzed {new Date(report.analyzedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
              </span>
              <span aria-hidden="true">·</span>
              <span
                className={
                  report.analysisMode === 'LOCAL_FALLBACK'
                    ? 'font-medium text-amber-300'
                    : report.analysisMode === 'GEMINI_CACHED'
                      ? 'font-medium text-cyan-300'
                      : 'text-slate-400'
                }
              >
                {report.analysisMode === 'LOCAL_FALLBACK'
                  ? 'Local Rule-Based Engine (0 API calls)'
                  : report.analysisMode === 'GEMINI_CACHED'
                    ? 'Cached Gemini Result (0 API calls)'
                    : 'Gemini AI + Search Grounding'}
              </span>
            </div>
          </div>

          {/* Confidence Score Gauge */}
          <div className="flex shrink-0 flex-col justify-between rounded-lg border border-[#1F2937] bg-[#0B0F19] px-4 py-3 xl:w-52">
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-xs font-medium text-slate-400">
                Confidence Score
              </span>
              <span
                className={`font-mono text-xl font-bold tabular-nums ${verdictStyle.textClass}`}
              >
                {report.confidenceScore}%
              </span>
            </div>
            <div
              role="progressbar"
              aria-valuenow={report.confidenceScore}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Verdict confidence score"
              className="mt-2 h-2 w-full overflow-hidden rounded-full bg-[#1F2937]"
            >
              <div
                className={`h-full rounded-full transition-all duration-300 ${verdictStyle.barClass}`}
                style={{ width: `${report.confidenceScore}%` }}
              />
            </div>
          </div>
        </div>

        {/* Recommended Action, Report Exports & Confidence Limitations Row */}
        <div className="mt-4 space-y-2.5 border-t border-[#1F2937] pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-slate-400">
                Recommended Action:
              </span>
              <span className="inline-flex items-center rounded-full border border-cyan-500/35 bg-cyan-500/10 px-3 py-1 font-semibold text-cyan-200">
                {defangNarrativeText(report.recommendedAction)}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => handleExport22Section('markdown')}
                className="inline-flex h-8 items-center gap-1.5 rounded-full border border-[#1F2937] bg-[#0B0F19] px-3 text-xs font-semibold text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-300 whitespace-nowrap cursor-pointer"
              >
                <FileText className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                <span>22-Sec Report (MD)</span>
              </button>
              <button
                type="button"
                onClick={() => handleExport22Section('json')}
                className="inline-flex h-8 items-center gap-1.5 rounded-full border border-[#1F2937] bg-[#0B0F19] px-3 text-xs font-semibold text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-300 whitespace-nowrap cursor-pointer"
              >
                <Download className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                <span>22-Sec JSON</span>
              </button>
            </div>
          </div>
          {report.confidenceLimitations && (
            <p className="text-xs leading-relaxed text-slate-400">
              <span className="font-semibold text-slate-300">Confidence Limitations: </span>
              {defangNarrativeText(report.confidenceLimitations)}
            </p>
          )}
        </div>
      </section>

      {/* 2. Executive Triage Rationale & Domain Grounding */}
      <section
        aria-label="Executive Triage Rationale"
        className="rounded-xl border border-[#1F2937] bg-[#111827] p-5"
      >
        <h3 className="text-sm font-semibold text-slate-100">
          Executive Triage Rationale
        </h3>

        <ul className="mt-3 space-y-2.5 text-sm leading-relaxed text-slate-300">
          {report.executiveRationale.map((point, idx) => (
            <li key={idx} className="flex items-start gap-2.5">
              <span
                className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400"
                aria-hidden="true"
              />
              <span className="break-words">{defangNarrativeText(point)}</span>
            </li>
          ))}
        </ul>

        {/* Evidence References & Investigation Gaps */}
        {((report.evidenceReferences && report.evidenceReferences.length > 0) ||
          (report.investigationGaps && report.investigationGaps.length > 0)) && (
          <div className="mt-4 grid grid-cols-1 gap-4 border-t border-[#1F2937] pt-4 lg:grid-cols-2">
            {report.evidenceReferences && report.evidenceReferences.length > 0 && (
              <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3.5">
                <p className="text-xs font-semibold text-slate-200">
                  Evidence References
                </p>
                <ul className="mt-2 space-y-1.5 text-xs leading-relaxed text-slate-300">
                  {report.evidenceReferences.map((ref, idx) => (
                    <li key={idx} className="break-words font-mono text-[11px] text-slate-300">
                      • {defangNarrativeText(ref)}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {report.investigationGaps && report.investigationGaps.length > 0 && (
              <div className="rounded-lg border border-amber-500/25 bg-amber-500/5 p-3.5">
                <p className="text-xs font-semibold text-amber-200">
                  Investigation Gaps &amp; Follow-Up Checks
                </p>
                <ul className="mt-2 space-y-1.5 text-xs leading-relaxed text-amber-100/90">
                  {report.investigationGaps.map((gap, idx) => (
                    <li key={idx} className="break-words">
                      • {defangNarrativeText(gap)}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {/* Google Search Grounding Verification */}
        <div className="mt-4 border-t border-[#1F2937] pt-4">
          <div className="flex items-start gap-2.5">
            <Globe className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <p className="text-xs font-semibold text-slate-200">
                Domain Grounding Verification
              </p>
              <p className="mt-1 text-xs leading-relaxed text-slate-400 break-words">
                {defangNarrativeText(report.groundingSummary)}
              </p>

              {report.groundingSources.length > 0 && (
                <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[11px] text-slate-400">
                  <span className="font-medium text-slate-500">
                    Search references (defanged):
                  </span>
                  {report.groundingSources.map((src, i) => (
                    <span
                      key={`${src.domain}-${i}`}
                      className="inline-flex items-center gap-1.5 font-mono text-slate-300"
                    >
                      <span className="font-sans text-slate-400 truncate max-w-[180px]">
                        {src.title}
                      </span>
                      <span className="text-slate-600" aria-hidden="true">
                        /
                      </span>
                      <span className="text-cyan-400">{src.domain}</span>
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* 3. Authentication & Header Forensics Card */}
      <section
        aria-label="Authentication and Header Forensics"
        className="rounded-xl border border-[#1F2937] bg-[#111827] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <MailCheck className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              Authentication &amp; Header Forensics
            </h3>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <AuthPill label="SPF" status={report.authForensics.spf} />
            <AuthPill label="DKIM" status={report.authForensics.dkim} />
            <AuthPill label="DMARC" status={report.authForensics.dmarc} />
          </div>
        </div>

        {/* Alignment & Relay Fields */}
        <div className="mt-4 grid grid-cols-1 gap-3 border-t border-[#1F2937] pt-4 sm:grid-cols-2">
          <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3">
            <p className="text-[11px] font-medium text-slate-400">From</p>
            <p className="mt-1 break-all font-mono text-xs text-slate-100">
              {defangNarrativeText(report.authForensics.fromAddress)}
            </p>
          </div>
          <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3">
            <p className="text-[11px] font-medium text-slate-400">Reply-To</p>
            <p className="mt-1 break-all font-mono text-xs text-slate-100">
              {defangNarrativeText(report.authForensics.replyToAddress)}
            </p>
          </div>
          <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3">
            <p className="text-[11px] font-medium text-slate-400">Return-Path</p>
            <p className="mt-1 break-all font-mono text-xs text-slate-100">
              {defangNarrativeText(report.authForensics.returnPath)}
            </p>
          </div>
          <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[11px] font-medium text-slate-400">
                Originating Relay IP
              </p>
              {report.authForensics.originatingIp &&
                !report.authForensics.originatingIp.toLowerCase().includes('not found') && (
                  <button
                    type="button"
                    onClick={() =>
                      copyText(report.authForensics.originatingIp, 'origin-ip')
                    }
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    {copiedKey === 'origin-ip' ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                        <span className="text-emerald-300">Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                )}
            </div>
            <p className="mt-1 break-all font-mono text-xs text-cyan-200">
              {defangNarrativeText(report.authForensics.originatingIp)}
            </p>
          </div>
        </div>

        {/* Alignment Analysis, DMARC Policy, DKIM Verification Caveat, & Attachment Hashes */}
        <div className="mt-4 space-y-2.5 text-xs">
          <div className="flex flex-wrap items-baseline gap-2">
            <span className="font-semibold text-slate-300">
              Header Alignment:
            </span>
            <span className={`font-semibold ${alignmentMeta.className}`}>
              {alignmentMeta.text}
            </span>
            {report.authForensics.dmarcPolicy && report.authForensics.dmarcPolicy !== 'unknown' && (
              <>
                <span className="text-slate-600" aria-hidden="true">·</span>
                <span className="font-mono text-slate-300">
                  DMARC p={report.authForensics.dmarcPolicy}
                </span>
              </>
            )}
            {typeof report.authForensics.spfAligned === 'boolean' && (
              <>
                <span className="text-slate-600" aria-hidden="true">·</span>
                <span className="font-mono text-slate-400">
                  SPF-Align: {report.authForensics.spfAligned ? 'YES' : 'NO'}
                </span>
              </>
            )}
            {typeof report.authForensics.dkimAligned === 'boolean' && (
              <>
                <span className="text-slate-600" aria-hidden="true">·</span>
                <span className="font-mono text-slate-400">
                  DKIM-Align: {report.authForensics.dkimAligned ? 'YES' : 'NO'}
                </span>
              </>
            )}
            {report.authForensics.receivedChain && report.authForensics.receivedChain.length > 0 && (
              <>
                <span className="text-slate-600" aria-hidden="true">·</span>
                <span className="font-mono text-slate-400">
                  Received Hops: {report.authForensics.receivedChain.length}
                </span>
              </>
            )}
            <span className="text-slate-600" aria-hidden="true">
              ·
            </span>
            <span className="text-slate-400">
              {defangNarrativeText(report.authForensics.alignmentDetails)}
            </span>
          </div>

          {report.authForensics.dkimVerificationNote && (
            <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2 text-xs text-slate-300">
              <span className="font-semibold text-slate-200">
                DKIM Verification Scope:{' '}
              </span>
              {defangNarrativeText(report.authForensics.dkimVerificationNote)}
            </div>
          )}

          {report.authForensics.thirdPartyMailerNote && (
            <div className="rounded-lg border border-cyan-500/25 bg-cyan-500/5 px-3.5 py-2.5 text-xs text-cyan-100">
              <span className="font-semibold text-cyan-300">
                Third-Party Mailer Calibration:{' '}
              </span>
              {defangNarrativeText(report.authForensics.thirdPartyMailerNote)}
            </div>
          )}

          {report.authForensics.attachments && report.authForensics.attachments.length > 0 && (
            <div className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3">
              <p className="text-[11px] font-semibold text-slate-300">
                Passive Attachment Metadata ({report.authForensics.attachments.length}) — Hashed Only, Never Executed
              </p>
              <div className="mt-2 space-y-1.5">
                {report.authForensics.attachments.map((att, idx) => (
                  <div
                    key={`${att.sha256}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1F2937] bg-[#111827] px-2.5 py-1.5 font-mono text-[11px]"
                  >
                    <span className="text-slate-100 break-all">
                      {att.filename} <span className="text-slate-400">({att.contentType}, {att.sizeBytes} B)</span>
                    </span>
                    <span className="text-cyan-300 break-all select-all">
                      SHA-256: {att.sha256}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Flagged Anomalies */}
        {report.authForensics.anomalies.length > 0 && (
          <div className="mt-4 border-t border-[#1F2937] pt-4">
            <p className="text-xs font-semibold text-slate-300">
              Flagged Header &amp; Behavioral Anomalies
            </p>
            <ul className="mt-2 space-y-1.5 text-xs leading-relaxed text-slate-300">
              {report.authForensics.anomalies.map((anomaly, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <AlertTriangle
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400"
                    aria-hidden="true"
                  />
                  <span className="break-words">
                    {defangNarrativeText(anomaly)}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {/* 4. Extracted & Defanged IoCs Table */}
      <section
        aria-label="Extracted and Defanged Indicators of Compromise"
        className="rounded-xl border border-[#1F2937] bg-[#111827] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Extracted &amp; Defanged IoCs{' '}
              <span className="ml-1 font-mono text-xs tabular-nums text-slate-400">
                ({safeIocs.length})
              </span>
            </h3>
            <p className="text-xs text-slate-400">
              All URLs, domains, and IPs are strictly defanged and rendered as non-clickable text.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => copyText(allIocsPlainText, 'all-iocs')}
              disabled={safeIocs.length === 0}
              className="inline-flex h-8 items-center gap-1.5 rounded-full border border-[#1F2937] bg-[#0B0F19] px-3.5 text-xs font-semibold text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-300 disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap cursor-pointer"
            >
              {copiedKey === 'all-iocs' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                  <span className="text-emerald-300">Copied All</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copy All IoCs</span>
                </>
              )}
            </button>

            {canExportStix ? (
              <button
                type="button"
                onClick={handleExportStix}
                className="inline-flex h-8 items-center gap-1.5 rounded-full border border-cyan-500/40 bg-cyan-500/10 px-3.5 text-xs font-semibold text-cyan-300 transition-colors hover:bg-cyan-500/20 whitespace-nowrap cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Export STIX 2.1</span>
              </button>
            ) : (
              <span className="inline-flex h-8 items-center gap-1.5 rounded-full border border-[#1F2937] bg-[#0B0F19] px-3 text-xs font-medium text-slate-400 whitespace-nowrap">
                <Lock className="h-3 w-3 text-amber-400" aria-hidden="true" />
                <span>STIX 2.1 · Tier-2+</span>
              </span>
            )}
          </div>
        </div>

        {safeIocs.length === 0 ? (
          <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4 text-center text-xs text-slate-400">
            No suspicious external indicators were extracted from this email.
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto rounded-lg border border-[#1F2937]">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1F2937] bg-[#0B0F19] text-[11px] font-semibold text-slate-400">
                  <th className="px-3.5 py-2.5 whitespace-nowrap">Type</th>
                  <th className="px-3.5 py-2.5">Defanged Value</th>
                  <th className="px-3.5 py-2.5">Risk Reason</th>
                  <th className="px-3.5 py-2.5 text-right whitespace-nowrap">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1F2937] bg-[#111827]">
                {safeIocs.map((ioc, idx) => {
                  const rowKey = `ioc-${idx}`;
                  return (
                    <tr
                      key={`${ioc.type}-${ioc.value}-${idx}`}
                      className="transition-colors hover:bg-[#161F31]"
                    >
                      <td className="px-3.5 py-2.5 align-top whitespace-nowrap">
                        <div className="flex flex-col gap-0.5">
                          <span className="font-mono font-semibold text-slate-200">
                            {ioc.type}
                          </span>
                          <span
                            className={`text-[10px] font-semibold ${SEVERITY_TEXT_CLASS[ioc.severity]}`}
                          >
                            {ioc.severity}
                          </span>
                        </div>
                      </td>
                      <td className="px-3.5 py-2.5 align-top">
                        {/* Strictly non-clickable <code> element — never an <a> hyperlink */}
                        <code className="break-all font-mono text-xs text-cyan-200 select-all">
                          {ioc.value}
                        </code>
                      </td>
                      <td className="px-3.5 py-2.5 align-top text-slate-300 leading-relaxed min-w-[200px]">
                        {ioc.riskReason}
                      </td>
                      <td className="px-3.5 py-2.5 align-top text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => copyText(ioc.value, rowKey)}
                          className="inline-flex h-7 items-center gap-1 rounded-full border border-[#1F2937] bg-[#0B0F19] px-2.5 text-[11px] font-semibold text-slate-300 transition-colors hover:border-cyan-500/50 hover:text-cyan-300 cursor-pointer"
                        >
                          {copiedKey === rowKey ? (
                            <>
                              <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                              <span className="text-emerald-300">Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="h-3 w-3" aria-hidden="true" />
                              <span>Copy</span>
                            </>
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 5. Remediation & Eradication Playbook */}
      {report.remediationPlaybook && report.remediationPlaybook.length > 0 && (
        <RemediationPlaybookCard
          reportId={report.id}
          steps={report.remediationPlaybook}
          canViewCommands={canViewCommands}
        />
      )}

      {/* 6. Cross-Platform SIEM Threat Hunt Queries */}
      {canViewSiem ? (
        <SiemQueriesCard queries={report.siemQueries} />
      ) : (
        <section
          aria-label="SIEM Threat Hunt Queries Restricted"
          className="rounded-xl border border-[#1F2937] bg-[#111827] p-5"
        >
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-400">
              <Terminal className="h-4 w-4" aria-hidden="true" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-semibold text-slate-100">
                  Cross-Platform SIEM Threat Hunt Queries
                </h3>
                <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-amber-300">
                  <Lock className="h-3 w-3" aria-hidden="true" />
                  <span>Tier-2 Responder Required</span>
                </span>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                Live-ready Splunk SPL, Microsoft Sentinel KQL, and Wazuh hunt queries contain non-defanged infrastructure indicators and are withheld by the server under the Principle of Least Privilege. Request Tier-2 Responder elevation from your SOC Administrator to unlock threat-hunt queries.
              </p>
            </div>
          </div>
        </section>
      )}

      {/* 6. One-Click Employee Response Draft */}
      <section
        aria-label="Employee Response Draft"
        className="rounded-xl border border-[#1F2937] bg-[#111827] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <MessageSquareText
              className="h-4 w-4 text-cyan-400"
              aria-hidden="true"
            />
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                One-Click Employee Response Draft
              </h3>
              <p className="text-xs text-slate-400">
                Verdict-tailored reply ready to paste into ServiceNow, Jira, or Zendesk.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => copyText(fullEmployeeDraft, 'employee-draft')}
            className="inline-flex h-8 items-center gap-1.5 rounded-full border border-cyan-500/40 bg-cyan-500/10 px-3.5 text-xs font-semibold text-cyan-300 transition-colors hover:bg-cyan-500/20 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copiedKey === 'employee-draft' ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                <span className="text-emerald-300">Copied Draft</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Copy Draft</span>
              </>
            )}
          </button>
        </div>

        <div className="mt-4 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4">
          <div className="border-b border-[#1F2937] pb-2.5 text-xs">
            <span className="font-semibold text-slate-400">Subject: </span>
            <span className="font-medium text-slate-100">
              {defangNarrativeText(report.employeeResponseDraft.subject)}
            </span>
          </div>
          <div className="mt-3 whitespace-pre-wrap text-sm leading-relaxed text-slate-300">
            {defangNarrativeText(report.employeeResponseDraft.body)}
          </div>
        </div>
      </section>

      {/* 7. Case Lifecycle, Analyst Notes & Audit Trail */}
      <section
        aria-label="Case Lifecycle and Analyst Notes"
        className="rounded-xl border border-[#1F2937] bg-[#111827] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ClipboardList className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Case Lifecycle &amp; Investigation Audit Trail
              </h3>
              <p className="text-xs text-slate-400">
                {isDemoMode
                  ? 'Read-only synthetic case workflow preview — mutations disabled in Portfolio Demo Mode.'
                  : 'Every lifecycle transition, assignment, verdict override, and note is recorded in PostgreSQL audit logs.'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="rounded-full border border-cyan-500/35 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] font-semibold text-cyan-300">
              Status: {caseStatus}
            </span>
            {assignedToEmail && (
              <span className="rounded-full border border-[#1F2937] bg-[#0B0F19] px-3 py-1 font-mono text-[11px] text-slate-300">
                Assignee: {assignedToEmail}
              </span>
            )}
          </div>
        </div>

        {/* Lifecycle Progress Bar & Transitions */}
        <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-[#1F2937] pt-4">
          {CASE_LIFECYCLE_ORDER.map((stepStatus) => {
            const isCurrent = stepStatus === caseStatus;
            const canTransition =
              !isDemoMode &&
              Boolean(onTransitionCaseStatus) &&
              VALID_NEXT_TRANSITIONS[caseStatus].includes(stepStatus);

            if (canTransition && onTransitionCaseStatus) {
              return (
                <button
                  key={stepStatus}
                  type="button"
                  disabled={workflowBusy}
                  onClick={() => void onTransitionCaseStatus(stepStatus)}
                  className="inline-flex h-8 items-center rounded-full border border-cyan-500/45 bg-cyan-500/10 px-3 font-mono text-[11px] font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/20 disabled:opacity-50 cursor-pointer"
                >
                  Move → {stepStatus}
                </button>
              );
            }

            return (
              <span
                key={stepStatus}
                className={`inline-flex h-8 items-center rounded-full border px-3 font-mono text-[11px] font-semibold ${
                  isCurrent
                    ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-300'
                    : 'border-[#1F2937] bg-[#0B0F19] text-slate-500'
                }`}
              >
                {stepStatus}
              </span>
            );
          })}
        </div>

        {workflowError && (
          <p role="alert" className="mt-2.5 text-xs text-red-300">
            {workflowError}
          </p>
        )}

        {/* Analyst Notes & Audit History */}
        <div className="mt-4 grid grid-cols-1 gap-4 border-t border-[#1F2937] pt-4 lg:grid-cols-2">
          <div className="space-y-3">
            <p className="text-xs font-semibold text-slate-200">
              Analyst Notes ({analystNotes.length})
            </p>
            {analystNotes.length === 0 ? (
              <p className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3 text-xs text-slate-400">
                No analyst notes recorded for this case yet.
              </p>
            ) : (
              <div className="space-y-2 max-h-52 overflow-y-auto pr-1">
                {analystNotes.map((note) => (
                  <div
                    key={note.id}
                    className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
                      <span className="font-mono text-cyan-300 truncate">{note.authorEmail}</span>
                      <span className="font-mono shrink-0">
                        {new Date(note.createdAt).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </span>
                    </div>
                    <p className="mt-1.5 text-slate-200 leading-relaxed break-words">
                      {defangNarrativeText(note.content)}
                    </p>
                  </div>
                ))}
              </div>
            )}

            {!isDemoMode && onAddAnalystNote && (
              <div className="flex gap-2">
                <input
                  type="text"
                  value={noteDraft}
                  onChange={(e) => setNoteDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      void handleSubmitNote();
                    }
                  }}
                  placeholder="Add investigation note..."
                  className="flex-1 rounded-lg border border-[#1F2937] bg-[#0B0F19] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-[#06B6D4] focus:outline-none"
                />
                <button
                  type="button"
                  disabled={workflowBusy || !noteDraft.trim()}
                  onClick={() => void handleSubmitNote()}
                  className="inline-flex h-9 items-center gap-1.5 rounded-full bg-[#06B6D4] px-3.5 text-xs font-bold text-[#0B0F19] transition-colors hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
                >
                  <Send className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Add Note</span>
                </button>
              </div>
            )}
          </div>

          <div className="space-y-3">
            <p className="text-xs font-semibold text-slate-200">
              Case Audit History ({auditHistory.length})
            </p>
            {auditHistory.length === 0 ? (
              <p className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3 text-xs text-slate-400">
                Audit trail entries populate automatically on triage, workflow transitions, and exports.
              </p>
            ) : (
              <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                {auditHistory.map((entry) => (
                  <div
                    key={entry.id}
                    className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <span className="font-mono font-semibold text-emerald-300">
                        {entry.action}
                      </span>
                      <span className="font-mono text-slate-400">
                        {new Date(entry.timestamp).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-300 leading-relaxed break-words">
                      {defangNarrativeText(entry.details)}
                    </p>
                    <p className="mt-1 font-mono text-[10px] text-slate-500">
                      Actor: {entry.actorEmail} ({entry.actorRole})
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
