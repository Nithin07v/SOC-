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
import { DEFAULT_ORGANIZATION_CONTEXT } from './data/sampleEmails';
import { firebaseAuth } from './firebase';
import { hasPermission, type AuthUser } from './types/auth';
import type {
  OrganizationContext,
  QuotaSnapshot,
  SampleEmailPreset,
  ScreenshotPayload,
  TriageHistoryItem,
  TriageReport,
} from './types/triage';
import {
  buildRuleBasedFallbackReport,
  runLocalPreExtraction,
} from './utils/localForensics';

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

  const [report, setReport] = useState<TriageReport | null>(null);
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

  const canEditOrgPolicy = hasPermission(currentUser, 'org_context:write');
  const canManageUsers = hasPermission(currentUser, 'users:manage');
  const canViewSiem = hasPermission(currentUser, 'siem:view');
  const canViewCommands = hasPermission(currentUser, 'containment:commands');
  const canExportStix = hasPermission(currentUser, 'stix:export');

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
    setHistory([]);
    setError(null);
    setDedupNotice(null);
    setQuotaSnapshot(null);
    setCooldownRemaining(0);
    lastCompletedKeyRef.current = null;
    lastCompletedModeRef.current = null;
  }, []);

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

  // Persist history scoped strictly to the authenticated user's Firebase UID
  useEffect(() => {
    if (!currentUser) return;
    try {
      localStorage.setItem(
        `${HISTORY_STORAGE_PREFIX}${currentUser.uid}`,
        JSON.stringify(history)
      );
    } catch {
      // Ignore storage quota errors
    }
  }, [currentUser, history]);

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
    if (!currentUser) return;

    // 1. Synchronous duplicate-click guard
    if (inFlightRef.current) {
      return;
    }

    if (!headers.trim() && !body.trim() && !screenshot) {
      setError('Please provide SMTP headers, email body content, or a screenshot first.');
      return;
    }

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
    body,
    cooldownRemaining,
    currentEvidenceKey,
    currentUser,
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

  // Gate entire application behind Firebase Authentication + Email Verification
  if (!currentUser || !currentUser.emailVerified || !firebaseUser?.emailVerified) {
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
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#0B0F19] text-slate-100">
      <TopHeader
        currentUser={currentUser}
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
        onSignOut={() => void handleSignOut()}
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
        canEditOrgPolicy={canEditOrgPolicy}
        onChange={handleOrgContextChange}
        onClose={() => setOrgDrawerOpen(false)}
      />

      {canManageUsers && (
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
              dailyQuotaExhausted={Boolean(quotaSnapshot?.dailyExhausted)}
              cooldownRemaining={cooldownRemaining}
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
              dailyQuotaExhausted={Boolean(quotaSnapshot?.dailyExhausted)}
              cooldownRemaining={cooldownRemaining}
              canViewSiem={canViewSiem}
              canViewCommands={canViewCommands}
              canExportStix={canExportStix}
              onRetry={handleRunTriage}
              onSelectSample={handleSelectSample}
            />
          </div>
        </div>
      </main>
    </div>
  );
}
