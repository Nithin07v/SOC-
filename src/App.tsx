import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  onAuthStateChanged,
  signOut as firebaseSignOut,
  type User as FirebaseUser,
} from 'firebase/auth';
import { AdminAccessDrawer } from './components/AdminAccessDrawer';
import { AuthPage } from './components/AuthPage';
import {
  EvidenceIngestionPanel,
  TRIAGE_PROGRESS_STEPS,
} from './components/EvidenceIngestionPanel';
import { OrganizationContextDrawer } from './components/OrganizationContextDrawer';
import { TopHeader } from './components/TopHeader';
import { TriageReportPanel } from './components/TriageReportPanel';
import {
  DEMO_CASES,
  DEMO_ORGANIZATION_CONTEXT,
  DEMO_READONLY_USER,
  type DemoCaseRecord,
} from './data/demoCases';
import { DEFAULT_ORGANIZATION_CONTEXT } from './data/sampleEmails';
import { firebaseAuth } from './firebase';
import {
  hasPermission,
  type AnalystNote,
  type AuditLogEntry,
  type AuthUser,
} from './types/auth';
import type {
  CaseStatus,
  OrganizationContext,
  QuotaSnapshot,
  SampleEmailPreset,
  ScreenshotPayload,
  TriageHistoryItem,
  TriageReport,
} from './types/triage';
import {
  build22SectionInvestigationReport,
  render22SectionMarkdown,
} from './utils/investigationReport';
import {
  buildRuleBasedFallbackReport,
  runLocalPreExtraction,
} from './utils/localForensics';
import { buildValidatedStix21Bundle } from './utils/stixExport';

const HISTORY_STORAGE_PREFIX = 'soc_triage_case_history_v2_';
const MAX_HISTORY_ITEMS = 20;

function loadStoredHistory(userId: string): TriageHistoryItem[] {
  try {
    const raw = localStorage.getItem(`${HISTORY_STORAGE_PREFIX}${userId}`);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as TriageHistoryItem[]) : [];
  } catch {
    return [];
  }
}

function buildEvidenceKey(
  headers: string,
  body: string,
  screenshot: ScreenshotPayload | null,
  orgContext: OrganizationContext
): string {
  const imgTag = screenshot
    ? `${screenshot.mimeType}:${screenshot.sizeBytes}:${screenshot.base64.slice(0, 64)}:${screenshot.base64.slice(-32)}`
    : 'none';
  return `${headers.trim()}||${body.trim()}||${imgTag}||${JSON.stringify(orgContext)}`;
}

function filterReportForUser(
  report: TriageReport,
  user: AuthUser
): TriageReport {
  const canViewSiem = hasPermission(user, 'siem:view');
  const canViewCommands = hasPermission(user, 'containment:commands');
  if (canViewSiem && canViewCommands) return report;

  return {
    ...report,
    remediationPlaybook: report.remediationPlaybook?.map((step) =>
      canViewCommands
        ? step
        : {
            phase: step.phase,
            title: step.title,
            action: step.action,
            owner: step.owner,
          }
    ),
    siemQueries: canViewSiem
      ? report.siemQueries
      : {
          splunkSpl:
            '// Restricted by Principle of Least Privilege: Tier-2 Responder or SOC Admin clearance required.',
          sentinelKql:
            '// Restricted by Principle of Least Privilege: Tier-2 Responder or SOC Admin clearance required.',
          wazuhOpenSearch:
            '// Restricted by Principle of Least Privilege: Tier-2 Responder or SOC Admin clearance required.',
        },
  };
}

export default function App() {
  const [authReady, setAuthReady] = useState(false);
  const [firebaseUser, setFirebaseUser] = useState<FirebaseUser | null>(null);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [pendingBootstrapClaim, setPendingBootstrapClaim] = useState(false);
  const [serverConfigError, setServerConfigError] = useState<string | null>(null);

  const [orgContext, setOrgContext] = useState<OrganizationContext>(
    DEFAULT_ORGANIZATION_CONTEXT
  );
  const [orgDrawerOpen, setOrgDrawerOpen] = useState(false);
  const [adminDrawerOpen, setAdminDrawerOpen] = useState(false);

  const [headers, setHeaders] = useState('');
  const [body, setBody] = useState('');
  const [fileName, setFileName] = useState('');
  const [screenshot, setScreenshot] = useState<ScreenshotPayload | null>(null);

  const [demoMode, setDemoMode] = useState(false);
  const [activeDemoCaseId, setActiveDemoCaseId] = useState<string>(DEMO_CASES[0].id);

  const [report, setReport] = useState<TriageReport | null>(null);
  const [activeCaseStatus, setActiveCaseStatus] = useState<CaseStatus>('NEW');
  const [activeCaseAssignee, setActiveCaseAssignee] = useState<string | null>(null);
  const [activeCaseNotes, setActiveCaseNotes] = useState<AnalystNote[]>([]);
  const [activeCaseAuditHistory, setActiveCaseAuditHistory] = useState<AuditLogEntry[]>([]);
  const [workflowBusy, setWorkflowBusy] = useState(false);
  const [workflowError, setWorkflowError] = useState<string | null>(null);

  const [history, setHistory] = useState<TriageHistoryItem[]>([]);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [progressStepIndex, setProgressStepIndex] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [dedupNotice, setDedupNotice] = useState<string | null>(null);
  const [quotaSnapshot, setQuotaSnapshot] = useState<QuotaSnapshot | null>(null);
  const [cooldownRemaining, setCooldownRemaining] = useState(0);

  // Synchronous lock preventing duplicate rapid clicks on Analyse / Retry
  const inFlightRef = useRef(false);
  const lastCompletedKeyRef = useRef<string | null>(null);
  const lastCompletedModeRef = useRef<TriageReport['analysisMode'] | null>(null);
  const stepTimerRef = useRef<number | null>(null);

  const activeUser = demoMode ? DEMO_READONLY_USER : currentUser;
  const canEditOrgPolicy = !demoMode && hasPermission(activeUser, 'org_context:write');
  const canManageUsers = !demoMode && hasPermission(activeUser, 'users:manage');
  const canViewSiem = hasPermission(activeUser, 'siem:view');
  const canViewCommands = hasPermission(activeUser, 'containment:commands');
  const canExportStix = hasPermission(activeUser, 'stix:export');

  const getFreshIdToken = useCallback(async (): Promise<string | null> => {
    const active = firebaseAuth.currentUser;
    if (!active) return null;
    try {
      return await active.getIdToken();
    } catch {
      return null;
    }
  }, []);

  const clearWorkspaceState = useCallback(() => {
    setCurrentUser(null);
    setPendingBootstrapClaim(false);
    setOrgDrawerOpen(false);
    setAdminDrawerOpen(false);
    setHeaders('');
    setBody('');
    setFileName('');
    setScreenshot(null);
    setReport(null);
    setActiveCaseStatus('NEW');
    setActiveCaseAssignee(null);
    setActiveCaseNotes([]);
    setActiveCaseAuditHistory([]);
    setWorkflowError(null);
    setHistory([]);
    setError(null);
    setDedupNotice(null);
    setQuotaSnapshot(null);
    setCooldownRemaining(0);
    lastCompletedKeyRef.current = null;
    lastCompletedModeRef.current = null;
  }, []);

  const loadDemoCase = useCallback((demoCase: DemoCaseRecord) => {
    setActiveDemoCaseId(demoCase.id);
    setOrgContext(DEMO_ORGANIZATION_CONTEXT);
    setHeaders(demoCase.headers);
    setBody(demoCase.body);
    setFileName(demoCase.fileName);
    setScreenshot(null);
    setReport(demoCase.report);
    setActiveCaseStatus(demoCase.status);
    setActiveCaseAssignee(demoCase.assignedToEmail);
    setActiveCaseNotes(demoCase.analystNotes);
    setActiveCaseAuditHistory(demoCase.auditHistory);
    setWorkflowError(null);
    setError(null);
    setDedupNotice(null);
  }, []);

  const handleEnterDemoMode = useCallback(() => {
    setDemoMode(true);
    setOrgDrawerOpen(false);
    setAdminDrawerOpen(false);
    loadDemoCase(DEMO_CASES[0]);
  }, [loadDemoCase]);

  const handleExitDemoMode = useCallback(() => {
    setDemoMode(false);
    clearWorkspaceState();
    setOrgContext(DEFAULT_ORGANIZATION_CONTEXT);
  }, [clearWorkspaceState]);

  const handleSyncComplete = useCallback((user: AuthUser) => {
    setFirebaseUser(firebaseAuth.currentUser);
    setCurrentUser(user);
    setPendingBootstrapClaim(false);
    setServerConfigError(null);
    setHistory(loadStoredHistory(user.uid));
    setReport(null);
    setError(null);
    setDedupNotice(null);
    setOrgDrawerOpen(false);
    setAdminDrawerOpen(false);
    lastCompletedKeyRef.current = null;
    lastCompletedModeRef.current = null;
  }, []);

  const handleVerificationRefreshed = useCallback(
    async (user: FirebaseUser, claimAdmin: boolean) => {
      setFirebaseUser(user);
      setPendingBootstrapClaim(claimAdmin);
      if (user.emailVerified) {
        const idToken = await user.getIdToken(true);
        const endpoint = claimAdmin ? '/api/auth/bootstrap-admin' : '/api/auth/sync';
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${idToken}`,
          },
          body: JSON.stringify({ fullName: user.displayName || undefined }),
        });
        const data = (await res.json().catch(() => ({}))) as {
          user?: AuthUser;
          error?: string;
          code?: string;
        };
        if (res.ok && data.user) {
          handleSyncComplete(data.user);
        } else if (data.code === 'CONFIG_ERROR' && data.error) {
          setServerConfigError(data.error);
        }
      }
    },
    [handleSyncComplete]
  );

  // Restore persisted Firebase Auth session automatically across page reloads
  useEffect(() => {
    let active = true;
    const unsubscribe = onAuthStateChanged(firebaseAuth, async (fbUser) => {
      if (!active) return;
      setFirebaseUser(fbUser);

      if (!fbUser) {
        clearWorkspaceState();
        setAuthReady(true);
        return;
      }

      if (!fbUser.emailVerified) {
        setCurrentUser(null);
        setAuthReady(true);
        return;
      }

      // Sync verified Firebase user with server-side RBAC profile
      try {
        const idToken = await fbUser.getIdToken();
        const res = await fetch('/api/auth/sync', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${idToken}`,
          },
          body: JSON.stringify({ fullName: fbUser.displayName || undefined }),
        });
        if (!active) return;
        if (res.ok) {
          const data = (await res.json()) as { user?: AuthUser };
          if (data.user) {
            setServerConfigError(null);
            setCurrentUser(data.user);
            setHistory(loadStoredHistory(data.user.uid));
          }
        } else if (res.status === 401 || res.status === 403) {
          // Suspended or revoked on server — sign out client cleanly
          await firebaseSignOut(firebaseAuth).catch(() => undefined);
          clearWorkspaceState();
        } else {
          const errData = (await res.json().catch(() => ({}))) as {
            error?: string;
            code?: string;
          };
          if (errData.code === 'CONFIG_ERROR' && errData.error) {
            setServerConfigError(errData.error);
          }
        }
      } catch {
        // Leave user at AuthPage if backend unreachable
      } finally {
        if (active) setAuthReady(true);
      }
    });

    return () => {
      active = false;
      unsubscribe();
    };
  }, [clearWorkspaceState]);

  const handleSignOut = useCallback(async () => {
    const idToken = await getFreshIdToken();
    clearWorkspaceState();
    if (idToken) {
      try {
        await fetch('/api/auth/logout', {
          method: 'POST',
          headers: { Authorization: `Bearer ${idToken}` },
        });
      } catch {
        // Ignore network errors during logout cleanup
      }
    }
    try {
      await firebaseSignOut(firebaseAuth);
    } catch {
      // Ignore client sign-out error
    }
  }, [clearWorkspaceState, getFreshIdToken]);

  const handleSessionUnauthorized = useCallback(() => {
    void handleSignOut();
  }, [handleSignOut]);

  // Local deterministic pre-extraction (0 Gemini API calls)
  const localPreExtraction = useMemo(() => {
    if (!headers.trim() && !body.trim()) return null;
    return runLocalPreExtraction(headers, body, orgContext);
  }, [headers, body, orgContext]);

  const currentEvidenceKey = useMemo(
    () => buildEvidenceKey(headers, body, screenshot, orgContext),
    [headers, body, screenshot, orgContext]
  );

  // Sync shared organization context & quota once authenticated (0 Gemini API calls)
  useEffect(() => {
    if (!currentUser || !firebaseUser?.emailVerified) return;
    let active = true;

    void (async () => {
      const token = await getFreshIdToken();
      if (!active || !token) return;
      const authHeaders = { Authorization: `Bearer ${token}` };

      try {
        const [orgRes, quotaRes] = await Promise.all([
          fetch('/api/org-context', { headers: authHeaders }),
          fetch('/api/quota', { headers: authHeaders }),
        ]);

        if (!active) return;
        if (orgRes.status === 401 || quotaRes.status === 401) {
          void handleSignOut();
          return;
        }
        if (orgRes.ok) {
          const orgData = (await orgRes.json()) as {
            organizationContext?: OrganizationContext;
          };
          if (active && orgData.organizationContext) {
            setOrgContext(orgData.organizationContext);
          }
        }
        if (quotaRes.ok) {
          const quotaData = (await quotaRes.json()) as { quota?: QuotaSnapshot };
          if (active && quotaData.quota) {
            setQuotaSnapshot(quotaData.quota);
            if (quotaData.quota.cooldownSeconds > 0) {
              setCooldownRemaining(quotaData.quota.cooldownSeconds);
            }
          }
        }
      } catch {
        // Keep safe defaults on initial probe failure
      }
    })();

    return () => {
      active = false;
    };
  }, [currentUser, firebaseUser, getFreshIdToken, handleSignOut]);

  // Tick down per-minute rate limit cooldown cleanly
  useEffect(() => {
    if (cooldownRemaining <= 0) return;
    const timer = window.setInterval(() => {
      setCooldownRemaining((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldownRemaining]);

  // Persist history scoped strictly to the authenticated user's Firebase UID (never in Demo Mode)
  useEffect(() => {
    if (!currentUser || demoMode) return;
    try {
      localStorage.setItem(
        `${HISTORY_STORAGE_PREFIX}${currentUser.uid}`,
        JSON.stringify(history)
      );
    } catch {
      // Ignore storage quota errors
    }
  }, [currentUser, demoMode, history]);

  useEffect(() => {
    return () => {
      if (stepTimerRef.current !== null) {
        window.clearInterval(stepTimerRef.current);
      }
    };
  }, []);

  // Clear stale dedup notice whenever evidence changes
  useEffect(() => {
    setDedupNotice(null);
  }, [currentEvidenceKey]);

  const handleOrgContextChange = useCallback(
    (next: OrganizationContext) => {
      setOrgContext(next);
      // Only SOC Admin persists shared company domain & VIP policy to the server
      if (canEditOrgPolicy) {
        void (async () => {
          const token = await getFreshIdToken();
          if (!token) return;
          const res = await fetch('/api/org-context', {
            method: 'PUT',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${token}`,
            },
            body: JSON.stringify({ organizationContext: next }),
          });
          if (res.status === 401) {
            void handleSignOut();
          }
        })();
      }
    },
    [canEditOrgPolicy, getFreshIdToken, handleSignOut]
  );

  const saveReportToHistory = useCallback(
    (nextReport: TriageReport) => {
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
    },
    [body, fileName, headers]
  );

  const handleSelectSample = useCallback((preset: SampleEmailPreset) => {
    setHeaders(preset.headers);
    setBody(preset.body);
    setFileName(preset.fileName);
    setScreenshot(null);
    setError(null);
    setDedupNotice(null);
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
    setDedupNotice(null);
  }, []);

  const handleRunTriage = useCallback(async () => {
    if (!activeUser) return;

    // 1. Synchronous duplicate-click guard
    if (inFlightRef.current) {
      return;
    }

    if (!headers.trim() && !body.trim() && !screenshot) {
      setError('Please provide SMTP headers, email body content, or a screenshot first.');
      return;
    }

    // Safe Read-Only Portfolio Demo Mode: strictly client-side deterministic analysis (0 API calls, 0 DB writes)
    if (demoMode) {
      const demoLocalReport = buildRuleBasedFallbackReport({
        headers,
        body,
        fileName: fileName || undefined,
        hasScreenshot: Boolean(screenshot),
        orgContext: DEMO_ORGANIZATION_CONTEXT,
        quotaExhausted: 'NONE',
        quotaMessage:
          'Read-Only Portfolio Demo Mode — evaluated deterministically in browser memory (0 live Gemini API calls, 0 database writes).',
      });
      setReport(demoLocalReport);
      setActiveCaseStatus('NEW');
      setActiveCaseAssignee(DEMO_READONLY_USER.email);
      setActiveCaseNotes([]);
      setActiveCaseAuditHistory([]);
      setError(null);
      setDedupNotice(null);
      return;
    }

    if (!currentUser) return;

    // 2. Prevent duplicate Gemini API call when identical evidence already has a Gemini AI report
    if (
      report &&
      lastCompletedKeyRef.current === currentEvidenceKey &&
      (lastCompletedModeRef.current === 'GEMINI_AI' ||
        lastCompletedModeRef.current === 'GEMINI_CACHED')
    ) {
      setDedupNotice(
        'This exact email and organization context was already analyzed with Gemini AI — showing the existing report to conserve your API quota (0 extra requests used).'
      );
      return;
    }

    // 3. If daily quota is exhausted or minute cooldown is active, run deterministic local fallback instantly without hitting Gemini
    if (quotaSnapshot?.dailyExhausted) {
      const dailyMsg =
        'Daily Gemini API quota exhausted (20 requests/day limit reached). Generated a Local Rule-Based Forensic Report preserving all extracted headers, defanged IoCs, and SIEM hunt queries until your daily quota resets.';
      const localReport = filterReportForUser(
        buildRuleBasedFallbackReport({
          headers,
          body,
          fileName: fileName || undefined,
          hasScreenshot: Boolean(screenshot),
          orgContext,
          quotaExhausted: 'DAILY',
          quotaMessage: dailyMsg,
        }),
        currentUser
      );
      setReport(localReport);
      setError(null);
      lastCompletedKeyRef.current = currentEvidenceKey;
      lastCompletedModeRef.current = 'LOCAL_FALLBACK';
      saveReportToHistory(localReport);
      return;
    }

    if (cooldownRemaining > 0) {
      const waitMsg = `Per-minute Gemini API rate limit active (5 req/min). Generated a Local Rule-Based Forensic Report preserving all extracted evidence — AI retry available in ${cooldownRemaining}s.`;
      const localReport = filterReportForUser(
        buildRuleBasedFallbackReport({
          headers,
          body,
          fileName: fileName || undefined,
          hasScreenshot: Boolean(screenshot),
          orgContext,
          quotaExhausted: 'PER_MINUTE',
          quotaMessage: waitMsg,
          retryAfterSeconds: cooldownRemaining,
        }),
        currentUser
      );
      setReport(localReport);
      setError(null);
      lastCompletedKeyRef.current = currentEvidenceKey;
      lastCompletedModeRef.current = 'LOCAL_FALLBACK';
      saveReportToHistory(localReport);
      return;
    }

    const token = await getFreshIdToken();
    if (!token) {
      void handleSignOut();
      return;
    }

    inFlightRef.current = true;
    setError(null);
    setDedupNotice(null);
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
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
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

      if (response.status === 401) {
        void handleSignOut();
        return;
      }

      const data = (await response.json()) as {
        report?: TriageReport;
        quota?: QuotaSnapshot;
        error?: string;
      };

      if (data.quota) {
        setQuotaSnapshot(data.quota);
        if (data.quota.cooldownSeconds > 0) {
          setCooldownRemaining(data.quota.cooldownSeconds);
        }
      }

      // Server returns a complete rule-based fallback report on 429 or upstream failure so all evidence is preserved
      if (data.report) {
        const nextReport = filterReportForUser(data.report, currentUser);
        setProgressStepIndex(TRIAGE_PROGRESS_STEPS.length);
        setReport(nextReport);
        setActiveCaseStatus('NEW');
        setActiveCaseAssignee(null);
        setActiveCaseNotes([]);
        setActiveCaseAuditHistory([]);
        setWorkflowError(null);
        setError(null);

        if (nextReport.retryAfterSeconds && nextReport.retryAfterSeconds > 0) {
          setCooldownRemaining(nextReport.retryAfterSeconds);
        }

        lastCompletedKeyRef.current = currentEvidenceKey;
        lastCompletedModeRef.current = nextReport.analysisMode ?? 'GEMINI_AI';
        saveReportToHistory(nextReport);
        return;
      }

      if (!response.ok) {
        throw new Error(
          data.error || `Server responded with status ${response.status}.`
        );
      }
    } catch (err: unknown) {
      const msg =
        err instanceof Error
          ? err.message
          : 'Unexpected network error while contacting the triage backend.';

      const offlineFallback = filterReportForUser(
        buildRuleBasedFallbackReport({
          headers,
          body,
          fileName: fileName || undefined,
          hasScreenshot: Boolean(screenshot),
          orgContext,
          quotaExhausted: 'UPSTREAM_ERROR',
          quotaMessage: `AI triage request failed (${msg}). All extracted headers, URLs, defanged IoCs, and SIEM hunt queries have been preserved in this Local Rule-Based Fallback Report.`,
        }),
        currentUser
      );
      setReport(offlineFallback);
      setError(null);
      lastCompletedKeyRef.current = currentEvidenceKey;
      lastCompletedModeRef.current = 'LOCAL_FALLBACK';
      saveReportToHistory(offlineFallback);
    } finally {
      if (stepTimerRef.current !== null) {
        window.clearInterval(stepTimerRef.current);
        stepTimerRef.current = null;
      }
      inFlightRef.current = false;
      setIsAnalyzing(false);
    }
  }, [
    activeUser,
    body,
    cooldownRemaining,
    currentEvidenceKey,
    currentUser,
    demoMode,
    fileName,
    getFreshIdToken,
    handleSignOut,
    headers,
    orgContext,
    quotaSnapshot,
    report,
    saveReportToHistory,
    screenshot,
  ]);

  const triggerDownload = useCallback((content: string, filename: string, mimeType: string) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, []);

  const handleExportStix = useCallback(async () => {
    if (!report || !canExportStix) return;

    if (!demoMode && currentUser) {
      const token = await getFreshIdToken();
      if (token) {
        try {
          const res = await fetch(`/api/cases/${encodeURIComponent(report.id)}/stix`, {
            headers: { Authorization: `Bearer ${token}` },
          });
          if (res.ok) {
            const text = await res.text();
            triggerDownload(text, `stix-2.1-${report.id.slice(0, 8)}.json`, 'application/stix+json');
            return;
          }
          if (res.status === 403) {
            const errData = (await res.json().catch(() => ({}))) as { error?: string };
            setWorkflowError(errData.error || 'STIX 2.1 export requires Tier-2+ clearance.');
            return;
          }
        } catch {
          // Fall through to client-side validated STIX 2.1 export if offline
        }
      }
    }

    const bundle = buildValidatedStix21Bundle(report, {
      caseId: report.id,
      orgId: activeUser?.orgId,
    });
    triggerDownload(
      JSON.stringify(bundle, null, 2),
      `stix-2.1-${report.id.slice(0, 8)}.json`,
      'application/stix+json'
    );
  }, [activeUser, canExportStix, currentUser, demoMode, getFreshIdToken, report, triggerDownload]);

  const handleExportReport = useCallback(
    async (format: 'markdown' | 'json') => {
      if (!report) return;

      if (!demoMode && currentUser) {
        const token = await getFreshIdToken();
        if (token) {
          try {
            const res = await fetch(
              `/api/cases/${encodeURIComponent(report.id)}/report?format=${format}`,
              { headers: { Authorization: `Bearer ${token}` } }
            );
            if (res.ok) {
              const text = await res.text();
              triggerDownload(
                text,
                `soc-investigation-22sec-${report.id.slice(0, 8)}.${format === 'markdown' ? 'md' : 'json'}`,
                format === 'markdown' ? 'text/markdown' : 'application/json'
              );
              return;
            }
          } catch {
            // Fall through to local 22-section report generator if offline
          }
        }
      }

      const doc = build22SectionInvestigationReport({
        caseId: report.id,
        caseStatus: activeCaseStatus,
        fileName: fileName || undefined,
        report,
        analyst: activeUser,
        ownerEmail: activeUser?.email,
        assignedToEmail: activeCaseAssignee,
        analystNotes: activeCaseNotes,
        auditHistory: activeCaseAuditHistory,
      });

      if (format === 'markdown') {
        triggerDownload(
          render22SectionMarkdown(doc),
          `soc-investigation-22sec-${report.id.slice(0, 8)}.md`,
          'text/markdown'
        );
      } else {
        triggerDownload(
          JSON.stringify(doc, null, 2),
          `soc-investigation-22sec-${report.id.slice(0, 8)}.json`,
          'application/json'
        );
      }
    },
    [
      activeCaseAssignee,
      activeCaseAuditHistory,
      activeCaseNotes,
      activeCaseStatus,
      activeUser,
      currentUser,
      demoMode,
      fileName,
      getFreshIdToken,
      report,
      triggerDownload,
    ]
  );

  const handleTransitionCaseStatus = useCallback(
    async (nextStatus: CaseStatus) => {
      if (demoMode || !report || !currentUser) return;
      const token = await getFreshIdToken();
      if (!token) return;
      setWorkflowBusy(true);
      setWorkflowError(null);
      try {
        const res = await fetch(`/api/cases/${encodeURIComponent(report.id)}/workflow`, {
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ status: nextStatus }),
        });
        const data = (await res.json().catch(() => ({}))) as {
          caseRecord?: {
            status: CaseStatus;
            assignedToEmail: string | null;
            analystNotes: AnalystNote[];
          };
          error?: string;
        };
        if (!res.ok || !data.caseRecord) {
          setWorkflowError(data.error || 'Failed to update case lifecycle status.');
          return;
        }
        setActiveCaseStatus(data.caseRecord.status);
        setActiveCaseAssignee(data.caseRecord.assignedToEmail);
        setActiveCaseNotes(data.caseRecord.analystNotes);
      } catch {
        setWorkflowError('Network error while updating case status.');
      } finally {
        setWorkflowBusy(false);
      }
    },
    [currentUser, demoMode, getFreshIdToken, report]
  );

  const handleAddAnalystNote = useCallback(
    async (content: string) => {
      if (demoMode || !report || !currentUser) return;
      const token = await getFreshIdToken();
      if (!token) return;
      setWorkflowBusy(true);
      setWorkflowError(null);
      try {
        const res = await fetch(`/api/cases/${encodeURIComponent(report.id)}/notes`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ content }),
        });
        const data = (await res.json().catch(() => ({}))) as {
          note?: AnalystNote;
          error?: string;
        };
        if (!res.ok || !data.note) {
          setWorkflowError(data.error || 'Failed to save analyst note.');
          return;
        }
        setActiveCaseNotes((prev) => [...prev, data.note!]);
      } catch {
        setWorkflowError('Network error while saving analyst note.');
      } finally {
        setWorkflowBusy(false);
      }
    },
    [currentUser, demoMode, getFreshIdToken, report]
  );

  const handleSelectHistoryItem = useCallback(
    (item: TriageHistoryItem) => {
      if (!currentUser) return;
      setHeaders(item.headers);
      setBody(item.body);
      setFileName(item.fileName || '');
      setScreenshot(null);
      setReport(filterReportForUser(item.report, currentUser));
      setError(null);
      setDedupNotice(null);
      lastCompletedKeyRef.current = buildEvidenceKey(
        item.headers,
        item.body,
        null,
        orgContext
      );
      lastCompletedModeRef.current = item.report.analysisMode ?? 'GEMINI_AI';
    },
    [currentUser, orgContext]
  );

  const handleDeleteHistoryItem = useCallback((id: string) => {
    setHistory((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const handleClearHistory = useCallback(() => {
    setHistory([]);
  }, []);

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#0B0F19] text-slate-100 flex items-center justify-center px-4">
        <div className="flex flex-col items-center gap-3">
          <div className="h-8 w-8 animate-spin rounded-full border-2 border-[#1F2937] border-t-[#06B6D4]" />
          <p className="font-mono text-xs text-slate-400">
            Verifying Firebase session...
          </p>
        </div>
      </div>
    );
  }

  // Gate live workspace behind Firebase Auth + Email Verification, unless user launched Read-Only Demo Mode
  if (!demoMode && (!currentUser || !currentUser.emailVerified || !firebaseUser?.emailVerified)) {
    return (
      <AuthPage
        pendingVerificationUser={
          firebaseUser && !firebaseUser.emailVerified ? firebaseUser : null
        }
        pendingBootstrapClaim={pendingBootstrapClaim}
        serverConfigError={serverConfigError}
        onSyncComplete={handleSyncComplete}
        onVerificationRefreshed={handleVerificationRefreshed}
        onSignOutPending={handleSignOut}
        onEnterDemoMode={handleEnterDemoMode}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#0B0F19] text-slate-100">
      <TopHeader
        currentUser={activeUser!}
        isDemoMode={demoMode}
        orgDrawerOpen={orgDrawerOpen}
        onToggleOrgDrawer={() => {
          setOrgDrawerOpen((prev) => !prev);
          setAdminDrawerOpen(false);
        }}
        adminDrawerOpen={adminDrawerOpen}
        onToggleAdminDrawer={() => {
          setAdminDrawerOpen((prev) => !prev);
          setOrgDrawerOpen(false);
        }}
        onSignOut={() => {
          if (demoMode) {
            handleExitDemoMode();
          } else {
            void handleSignOut();
          }
        }}
        companyDomain={orgContext.companyDomain}
        onSelectSample={handleSelectSample}
        history={demoMode ? [] : history}
        activeReportId={report?.id}
        onSelectHistoryItem={handleSelectHistoryItem}
        onDeleteHistoryItem={handleDeleteHistoryItem}
        onClearHistory={handleClearHistory}
      />

      {demoMode && (
        <div className="border-b border-cyan-500/30 bg-cyan-950/25">
          <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-full border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-0.5 font-mono text-[11px] font-bold text-cyan-200">
                READ-ONLY DEMO MODE
              </span>
              <span className="text-xs text-slate-300">
                5 synthetic <code className="text-cyan-300">.example</code> cases · 0 live Gemini API calls · 0 database writes
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {DEMO_CASES.map((dc) => (
                <button
                  key={dc.id}
                  type="button"
                  onClick={() => loadDemoCase(dc)}
                  className={`inline-flex h-7 items-center rounded-full border px-2.5 text-[11px] font-semibold transition-colors cursor-pointer ${
                    activeDemoCaseId === dc.id
                      ? 'border-[#06B6D4] bg-cyan-500/20 text-cyan-200'
                      : 'border-[#1F2937] bg-[#111827] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-200'
                  }`}
                >
                  {dc.shortLabel}
                </button>
              ))}
              <button
                type="button"
                onClick={handleExitDemoMode}
                className="ml-1 inline-flex h-7 items-center rounded-full border border-amber-500/40 bg-amber-500/10 px-3 text-[11px] font-semibold text-amber-200 hover:bg-amber-500/20 cursor-pointer"
              >
                Exit Demo &amp; Sign In
              </button>
            </div>
          </div>
        </div>
      )}

      <OrganizationContextDrawer
        isOpen={orgDrawerOpen}
        context={orgContext}
        canEditOrgPolicy={canEditOrgPolicy}
        onChange={handleOrgContextChange}
        onClose={() => setOrgDrawerOpen(false)}
      />

      {canManageUsers && currentUser && (
        <AdminAccessDrawer
          isOpen={adminDrawerOpen}
          getFreshIdToken={getFreshIdToken}
          currentUser={currentUser}
          onClose={() => setAdminDrawerOpen(false)}
          onSessionUnauthorized={handleSessionUnauthorized}
        />
      )}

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
              localPreExtraction={localPreExtraction}
              isAnalyzing={isAnalyzing}
              progressStepIndex={progressStepIndex}
              dailyQuotaExhausted={!demoMode && Boolean(quotaSnapshot?.dailyExhausted)}
              cooldownRemaining={demoMode ? 0 : cooldownRemaining}
              dedupNotice={dedupNotice}
              onHeadersChange={setHeaders}
              onBodyChange={setBody}
              onFileNameChange={setFileName}
              onScreenshotChange={setScreenshot}
              onClearAll={handleClearAll}
              onRunTriage={handleRunTriage}
              onOpenOrgDrawer={() => {
                setOrgDrawerOpen(true);
                setAdminDrawerOpen(false);
              }}
            />
          </div>

          {/* Right Column: 60% Triage Investigation Report */}
          <div>
            <TriageReportPanel
              report={report}
              isAnalyzing={isAnalyzing}
              error={error}
              dailyQuotaExhausted={!demoMode && Boolean(quotaSnapshot?.dailyExhausted)}
              cooldownRemaining={demoMode ? 0 : cooldownRemaining}
              canViewSiem={canViewSiem}
              canViewCommands={canViewCommands}
              canExportStix={canExportStix}
              isDemoMode={demoMode}
              caseStatus={activeCaseStatus}
              assignedToEmail={activeCaseAssignee}
              analystNotes={activeCaseNotes}
              auditHistory={activeCaseAuditHistory}
              workflowBusy={workflowBusy}
              workflowError={workflowError}
              onExportStix={handleExportStix}
              onExportReport={handleExportReport}
              onTransitionCaseStatus={handleTransitionCaseStatus}
              onAddAnalystNote={handleAddAnalystNote}
              onRetry={handleRunTriage}
              onSelectSample={handleSelectSample}
            />
          </div>
        </div>
      </main>
    </div>
  );
}
