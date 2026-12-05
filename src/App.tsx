import { useCallback, useEffect, useRef, useState } from 'react';
import {
  EvidenceIngestionPanel,
  TRIAGE_PROGRESS_STEPS,
} from './components/EvidenceIngestionPanel';
import { OrganizationContextDrawer } from './components/OrganizationContextDrawer';
import { TopHeader } from './components/TopHeader';
import { TriageReportPanel } from './components/TriageReportPanel';
import { DEFAULT_ORGANIZATION_CONTEXT } from './data/sampleEmails';
import type {
  OrganizationContext,
  SampleEmailPreset,
  ScreenshotPayload,
  TriageHistoryItem,
  TriageReport,
} from './types/triage';

const ORG_CONTEXT_STORAGE_KEY = 'soc_triage_org_context_v1';
const HISTORY_STORAGE_KEY = 'soc_triage_case_history_v1';
const MAX_HISTORY_ITEMS = 20;

function loadStoredOrgContext(): OrganizationContext {
  try {
    const raw = localStorage.getItem(ORG_CONTEXT_STORAGE_KEY);
    if (!raw) return DEFAULT_ORGANIZATION_CONTEXT;
    const parsed = JSON.parse(raw) as Partial<OrganizationContext>;
    if (
      typeof parsed.companyDomain === 'string' &&
      Array.isArray(parsed.vipExecutives) &&
      typeof parsed.targetDepartment === 'string'
    ) {
      return {
        companyDomain: parsed.companyDomain,
        vipExecutives: parsed.vipExecutives,
        targetDepartment: parsed.targetDepartment,
      };
    }
  } catch {
    // Fallback to defaults
  }
  return DEFAULT_ORGANIZATION_CONTEXT;
}

function loadStoredHistory(): TriageHistoryItem[] {
  try {
    const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as TriageHistoryItem[]) : [];
  } catch {
    return [];
  }
}

export default function App() {
  const [orgContext, setOrgContext] = useState<OrganizationContext>(() =>
    loadStoredOrgContext()
  );
  const [orgDrawerOpen, setOrgDrawerOpen] = useState(false);

  const [headers, setHeaders] = useState('');
  const [body, setBody] = useState('');
  const [fileName, setFileName] = useState('');
  const [screenshot, setScreenshot] = useState<ScreenshotPayload | null>(null);

  const [report, setReport] = useState<TriageReport | null>(null);
  const [history, setHistory] = useState<TriageHistoryItem[]>(() =>
    loadStoredHistory()
  );
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [progressStepIndex, setProgressStepIndex] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const stepTimerRef = useRef<number | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(ORG_CONTEXT_STORAGE_KEY, JSON.stringify(orgContext));
    } catch {
      // Ignore storage quota errors
    }
  }, [orgContext]);

  useEffect(() => {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history));
    } catch {
      // Ignore storage quota errors
    }
  }, [history]);

  useEffect(() => {
    return () => {
      if (stepTimerRef.current !== null) {
        window.clearInterval(stepTimerRef.current);
      }
    };
  }, []);

  const handleSelectSample = useCallback((preset: SampleEmailPreset) => {
    setHeaders(preset.headers);
    setBody(preset.body);
    setFileName(preset.fileName);
    setScreenshot(null);
    setError(null);
    setOrgContext((prev) => ({
      ...prev,
      targetDepartment: preset.targetDepartment,
    }));
  }, []);

  const handleClearAll = useCallback(() => {
    setHeaders('');
    setBody('');
    setFileName('');
    setScreenshot(null);
    setError(null);
  }, []);

  const handleRunTriage = useCallback(async () => {
    if (!headers.trim() && !body.trim() && !screenshot) {
      setError('Please provide SMTP headers, email body content, or a screenshot first.');
      return;
    }

    setError(null);
    setIsAnalyzing(true);
    setProgressStepIndex(0);

    if (stepTimerRef.current !== null) {
      window.clearInterval(stepTimerRef.current);
    }
    stepTimerRef.current = window.setInterval(() => {
      setProgressStepIndex((prev) =>
        prev < TRIAGE_PROGRESS_STEPS.length - 1 ? prev + 1 : prev
      );
    }, 1100);

    try {
      const response = await fetch('/api/triage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          headers,
          body,
          fileName: fileName || undefined,
          screenshot: screenshot
            ? {
                mimeType: screenshot.mimeType,
                base64: screenshot.base64,
              }
            : undefined,
          organizationContext: orgContext,
        }),
      });

      const data = (await response.json()) as {
        report?: TriageReport;
        error?: string;
      };

      if (!response.ok || !data.report) {
        throw new Error(
          data.error || `Server responded with status ${response.status}.`
        );
      }

      const nextReport = data.report;
      setProgressStepIndex(TRIAGE_PROGRESS_STEPS.length);
      setReport(nextReport);

      const historyEntry: TriageHistoryItem = {
        id: nextReport.id,
        analyzedAt: nextReport.analyzedAt,
        label: nextReport.subjectSummary || fileName || 'Reported Email Triage',
        verdict: nextReport.verdict,
        confidenceScore: nextReport.confidenceScore,
        techniqueId: nextReport.mitreAttack.techniqueId,
        headers,
        body,
        fileName: fileName || undefined,
        report: nextReport,
      };

      setHistory((prev) =>
        [historyEntry, ...prev.filter((item) => item.id !== historyEntry.id)].slice(
          0,
          MAX_HISTORY_ITEMS
        )
      );
    } catch (err: unknown) {
      const msg =
        err instanceof Error
          ? err.message
          : 'Unexpected network error while contacting the triage backend.';
      setError(msg);
    } finally {
      if (stepTimerRef.current !== null) {
        window.clearInterval(stepTimerRef.current);
        stepTimerRef.current = null;
      }
      setIsAnalyzing(false);
    }
  }, [body, fileName, headers, orgContext, screenshot]);

  const handleSelectHistoryItem = useCallback((item: TriageHistoryItem) => {
    setHeaders(item.headers);
    setBody(item.body);
    setFileName(item.fileName || '');
    setScreenshot(null);
    setReport(item.report);
    setError(null);
  }, []);

  const handleDeleteHistoryItem = useCallback((id: string) => {
    setHistory((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const handleClearHistory = useCallback(() => {
    setHistory([]);
  }, []);

  return (
    <div className="min-h-screen bg-[#0B0F19] text-slate-100">
      <TopHeader
        orgDrawerOpen={orgDrawerOpen}
        onToggleOrgDrawer={() => setOrgDrawerOpen((prev) => !prev)}
        companyDomain={orgContext.companyDomain}
        onSelectSample={handleSelectSample}
        history={history}
        activeReportId={report?.id}
        onSelectHistoryItem={handleSelectHistoryItem}
        onDeleteHistoryItem={handleDeleteHistoryItem}
        onClearHistory={handleClearHistory}
      />

      <OrganizationContextDrawer
        isOpen={orgDrawerOpen}
        context={orgContext}
        onChange={setOrgContext}
        onClose={() => setOrgDrawerOpen(false)}
      />

      <main className="mx-auto max-w-[1600px] px-4 py-6 sm:px-6">
        <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
          {/* Left Column: 40% Evidence Ingestion */}
          <div className="xl:sticky xl:top-22">
            <EvidenceIngestionPanel
              headers={headers}
              body={body}
              fileName={fileName}
              screenshot={screenshot}
              orgContext={orgContext}
              isAnalyzing={isAnalyzing}
              progressStepIndex={progressStepIndex}
              onHeadersChange={setHeaders}
              onBodyChange={setBody}
              onFileNameChange={setFileName}
              onScreenshotChange={setScreenshot}
              onClearAll={handleClearAll}
              onRunTriage={handleRunTriage}
              onOpenOrgDrawer={() => setOrgDrawerOpen(true)}
            />
          </div>

          {/* Right Column: 60% Triage Investigation Report */}
          <div>
            <TriageReportPanel
              report={report}
              isAnalyzing={isAnalyzing}
              error={error}
              onRetry={handleRunTriage}
              onSelectSample={handleSelectSample}
            />
          </div>
        </div>
      </main>
    </div>
  );
}
