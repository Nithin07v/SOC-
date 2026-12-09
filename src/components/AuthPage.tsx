import { useEffect, useState, type FormEvent } from 'react';
import {
  createUserWithEmailAndPassword,
  sendEmailVerification,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile,
  type User as FirebaseUser,
} from 'firebase/auth';
import {
  AlertOctagon,
  AlertTriangle,
  Check,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  LogOut,
  MailCheck,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  UserPlus,
} from 'lucide-react';
import { firebaseAuth, googleAuthProvider } from '../firebase';
import {
  ROLE_METADATA,
  type AuthStatusResponse,
  type AuthUser,
  type UserRole,
} from '../types/auth';

type AuthMode = 'bootstrap' | 'login' | 'signup' | 'reset';

interface AuthPageProps {
  pendingVerificationUser: FirebaseUser | null;
  pendingBootstrapClaim: boolean;
  serverConfigError?: string | null;
  onSyncComplete: (user: AuthUser) => void;
  onVerificationRefreshed: (user: FirebaseUser, claimAdmin: boolean) => Promise<void>;
  onSignOutPending: () => Promise<void>;
  onEnterDemoMode?: () => void;
}

const ROLE_ORDER: UserRole[] = ['tier1_analyst', 'tier2_responder', 'soc_admin'];

const ROLE_ACCENT: Record<UserRole, string> = {
  tier1_analyst: 'border-cyan-500/35 bg-cyan-500/10 text-cyan-300',
  tier2_responder: 'border-amber-500/35 bg-amber-500/10 text-amber-300',
  soc_admin: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300',
};

function mapFirebaseAuthError(err: unknown, projectId: string): string {
  const code = (err as { code?: string })?.code ?? '';
  switch (code) {
    case 'auth/invalid-credential':
    case 'auth/wrong-password':
    case 'auth/user-not-found':
      return 'Invalid email or password.';
    case 'auth/email-already-in-use':
      return 'An account with this email already exists. Switch to Sign In instead.';
    case 'auth/weak-password':
      return 'Password is too weak. Use at least 10 characters with upper, lower, and numbers.';
    case 'auth/invalid-email':
      return 'Enter a valid corporate email address.';
    case 'auth/too-many-requests':
      return 'Too many attempts. Wait a moment before trying again.';
    case 'auth/popup-closed-by-user':
      return 'Google sign-in popup was closed before completing authentication.';
    case 'auth/operation-not-allowed':
      return `Email/Password sign-in is not yet enabled in Firebase Console. Enable it under Authentication → Sign-in method → Email/Password for project "${projectId || 'your project'}", or use Continue with Google below.`;
    default:
      return err instanceof Error ? err.message : 'Authentication failed. Please try again.';
  }
}

export function AuthPage({
  pendingVerificationUser,
  pendingBootstrapClaim,
  serverConfigError,
  onSyncComplete,
  onVerificationRefreshed,
  onSignOutPending,
  onEnterDemoMode,
}: AuthPageProps) {
  const [statusLoading, setStatusLoading] = useState(true);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse>({
    needsAdminBootstrap: false,
    envAdminConfigured: false,
    firebaseProjectId: '',
  });
  const [mode, setMode] = useState<AuthMode>('login');

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [configError, setConfigError] = useState<string | null>(serverConfigError ?? null);
  const [infoNotice, setInfoNotice] = useState<string | null>(null);

  useEffect(() => {
    if (serverConfigError) {
      setConfigError(serverConfigError);
    }
  }, [serverConfigError]);

  useEffect(() => {
    let active = true;
    fetch('/api/auth/status')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: AuthStatusResponse | null) => {
        if (!active || !data) return;
        setAuthStatus(data);
        setMode(data.needsAdminBootstrap ? 'bootstrap' : 'login');
        if (data.firebaseConfigError) {
          setConfigError(data.firebaseConfigError);
        }
      })
      .catch(() => {
        // Default cleanly to login if probe fails
      })
      .finally(() => {
        if (active) setStatusLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  const switchMode = (nextMode: AuthMode) => {
    setMode(nextMode);
    setError(null);
    setInfoNotice(null);
    setPassword('');
    setConfirmPassword('');
  };

  const pwChecks = {
    length: password.length >= 10,
    upper: /[A-Z]/.test(password),
    lower: /[a-z]/.test(password),
    digit: /\d/.test(password),
  };

  const syncTokenWithBackend = async (
    fbUser: FirebaseUser,
    intent: 'bootstrap' | 'sync',
    explicitName?: string
  ): Promise<boolean> => {
    const idToken = await fbUser.getIdToken(true);
    const endpoint =
      intent === 'bootstrap' ? '/api/auth/bootstrap-admin' : '/api/auth/sync';
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({
        fullName: explicitName || fbUser.displayName || undefined,
      }),
    });

    const rawText = await response.text();
    let data: { user?: AuthUser; error?: string; code?: string; diagnosticCode?: string } = {};
    if (rawText) {
      try {
        data = JSON.parse(rawText) as {
          user?: AuthUser;
          error?: string;
          code?: string;
          diagnosticCode?: string;
        };
      } catch {
        data = {};
      }
    }

    if (!response.ok || !data.user) {
      if (
        data.code === 'CONFIG_ERROR' ||
        data.code === 'FIREBASE_CREDENTIAL_ERROR' ||
        data.diagnosticCode === 'FIREBASE_CREDENTIAL_ERROR'
      ) {
        setConfigError(
          data.error || 'Server Firebase Admin SDK configuration error.'
        );
        return false;
      }
      if (intent === 'bootstrap' && response.status === 409) {
        setAuthStatus((prev) => ({ ...prev, needsAdminBootstrap: false }));
        setMode('login');
      }
      const codeSuffix = data.code && response.status >= 500 ? ` [${data.code}]` : '';
      const fallbackMessage = data.error
        ? `${data.error}${codeSuffix}`
        : `Failed to synchronize RBAC profile with server (HTTP ${response.status}). Check server deployment logs and database configuration.`;
      throw new Error(fallbackMessage);
    }

    setConfigError(null);
    onSyncComplete(data.user);
    return true;
  };

  const handleGoogleSignIn = async () => {
    if (submitting) return;
    setError(null);
    setInfoNotice(null);
    setSubmitting(true);
    try {
      const credential = await signInWithPopup(firebaseAuth, googleAuthProvider);
      const intent = mode === 'bootstrap' ? 'bootstrap' : 'sync';
      await syncTokenWithBackend(credential.user, intent, credential.user.displayName ?? undefined);
    } catch (err: unknown) {
      setError(mapFirebaseAuthError(err, authStatus.firebaseProjectId));
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (submitting) return;
    setError(null);
    setInfoNotice(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail) {
      setError('Enter your corporate email address.');
      return;
    }

    if (mode === 'reset') {
      setSubmitting(true);
      try {
        await sendPasswordResetEmail(firebaseAuth, trimmedEmail);
        setInfoNotice(
          `If an account exists for ${trimmedEmail}, a Firebase password reset link has been sent. Check your inbox and spam folder.`
        );
      } catch (err: unknown) {
        setError(mapFirebaseAuthError(err, authStatus.firebaseProjectId));
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (mode === 'bootstrap' || mode === 'signup') {
      if (fullName.trim().length < 2) {
        setError('Please enter your full name (at least 2 characters).');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
      if (!pwChecks.length || !pwChecks.upper || !pwChecks.lower || !pwChecks.digit) {
        setError(
          'Password must be at least 10 characters and include uppercase, lowercase, and a number.'
        );
        return;
      }
    }

    setSubmitting(true);
    try {
      if (mode === 'login') {
        const credential = await signInWithEmailAndPassword(
          firebaseAuth,
          trimmedEmail,
          password
        );
        if (!credential.user.emailVerified) {
          // Stay signed in on Firebase client so the verification panel can resend/refresh
          await onVerificationRefreshed(credential.user, false);
          return;
        }
        await syncTokenWithBackend(credential.user, 'sync');
        return;
      }

      // Sign-Up or First-Run Admin Setup via Firebase Email/Password
      const credential = await createUserWithEmailAndPassword(
        firebaseAuth,
        trimmedEmail,
        password
      );
      await updateProfile(credential.user, { displayName: fullName.trim() });
      await sendEmailVerification(credential.user);
      setInfoNotice(
        `Verification email sent to ${trimmedEmail}. Open the link in your inbox (or spam folder), then click "I've Verified My Email — Continue".`
      );

      // Provision initial RBAC profile on backend (bootstrap requires verified email first)
      await onVerificationRefreshed(credential.user, mode === 'bootstrap');
    } catch (err: unknown) {
      setError(mapFirebaseAuthError(err, authStatus.firebaseProjectId));
    } finally {
      setSubmitting(false);
    }
  };

  const handleResendVerification = async () => {
    if (!pendingVerificationUser || submitting) return;
    setError(null);
    setInfoNotice(null);
    setSubmitting(true);
    try {
      await sendEmailVerification(pendingVerificationUser);
      setInfoNotice(
        `Verification email re-sent to ${pendingVerificationUser.email}. Open the link in your inbox, then click Refresh Verification Status.`
      );
    } catch (err: unknown) {
      setError(mapFirebaseAuthError(err, authStatus.firebaseProjectId));
    } finally {
      setSubmitting(false);
    }
  };

  const handleCheckVerification = async () => {
    if (!pendingVerificationUser || submitting) return;
    setError(null);
    setInfoNotice(null);
    setSubmitting(true);
    try {
      await pendingVerificationUser.reload();
      const refreshed = firebaseAuth.currentUser;
      if (!refreshed || !refreshed.emailVerified) {
        setError(
          'Your email is not marked as verified yet. Click the verification link in your inbox and try again.'
        );
        return;
      }
      await syncTokenWithBackend(
        refreshed,
        pendingBootstrapClaim ? 'bootstrap' : 'sync',
        refreshed.displayName ?? undefined
      );
    } catch (err: unknown) {
      setError(mapFirebaseAuthError(err, authStatus.firebaseProjectId));
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancelVerification = async () => {
    setError(null);
    setInfoNotice(null);
    try {
      await signOut(firebaseAuth);
    } finally {
      await onSignOutPending();
    }
  };

  return (
    <div className="min-h-screen bg-[#0B0F19] text-slate-100 flex flex-col justify-center px-4 py-8 sm:px-6">
      <div className="mx-auto w-full max-w-5xl">
        {/* Brand Header */}
        <div className="mb-8 flex items-center gap-3.5">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-500/35 bg-cyan-500/10 text-cyan-400">
            <ShieldAlert className="h-6 w-6" aria-hidden="true" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-100 sm:text-2xl">
              SOC Phishing &amp; BEC Triage Copilot
            </h1>
            <p className="text-xs text-slate-400">
              Firebase Authentication · Server-Verified Admin SDK Tokens · Principle of Least Privilege RBAC
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-12">
          {/* Left Column: Auth / Verification Form */}
          <div className="lg:col-span-6 rounded-xl border border-[#1F2937] bg-[#111827] p-6">
            {configError && (
              <div
                role="alert"
                aria-label="Server Firebase Configuration Error"
                className="mb-4 flex items-start gap-2.5 rounded-lg border border-amber-500/45 bg-amber-950/35 px-3.5 py-3 text-xs text-amber-200"
              >
                <AlertTriangle
                  className="mt-0.5 h-4 w-4 shrink-0 text-amber-400"
                  aria-hidden="true"
                />
                <div className="space-y-1">
                  <p className="font-semibold text-amber-100">
                    Server Firebase Configuration Error
                  </p>
                  <p className="leading-relaxed text-amber-200/90">{configError}</p>
                </div>
              </div>
            )}

            {pendingVerificationUser ? (
              <div className="space-y-4">
                <div className="flex items-start gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-cyan-500/35 bg-cyan-500/10 text-cyan-400">
                    <MailCheck className="h-5 w-5" aria-hidden="true" />
                  </div>
                  <div>
                    <h2 className="text-base font-bold text-slate-100">
                      Verify Your Corporate Email
                    </h2>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      We sent a Firebase verification link to{' '}
                      <span className="font-mono font-semibold text-cyan-300">
                        {pendingVerificationUser.email}
                      </span>
                      . Email verification is required before{' '}
                      {pendingBootstrapClaim
                        ? 'claiming the initial SOC Administrator role'
                        : 'accessing SOC triage operations'}
                      .
                    </p>
                  </div>
                </div>

                {infoNotice && (
                  <div className="flex items-start gap-2.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-200">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                    <span>{infoNotice}</span>
                  </div>
                )}

                {error && (
                  <div
                    role="alert"
                    className="flex items-start gap-2.5 rounded-lg border border-red-500/40 bg-red-950/35 px-3.5 py-2.5 text-xs text-red-200"
                  >
                    <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
                    <span>{error}</span>
                  </div>
                )}

                <div className="flex flex-col gap-2.5 pt-2">
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => void handleCheckVerification()}
                    className="inline-flex h-10 w-full items-center justify-center gap-2 rounded-full bg-[#06B6D4] px-5 text-xs font-bold text-[#0B0F19] transition-colors hover:bg-cyan-400 disabled:opacity-60 cursor-pointer"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${submitting ? 'animate-spin' : ''}`}
                      aria-hidden="true"
                    />
                    <span>I&apos;ve Verified My Email — Continue</span>
                  </button>

                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => void handleResendVerification()}
                    className="inline-flex h-10 w-full items-center justify-center gap-2 rounded-full border border-[#1F2937] bg-[#0B0F19] px-5 text-xs font-semibold text-slate-200 transition-colors hover:border-cyan-500/50 hover:text-cyan-300 disabled:opacity-60 cursor-pointer"
                  >
                    <MailCheck className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Resend Verification Email</span>
                  </button>

                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => void handleCancelVerification()}
                    className="inline-flex h-9 w-full items-center justify-center gap-1.5 rounded-full text-xs font-medium text-slate-400 hover:text-red-300 transition-colors cursor-pointer"
                  >
                    <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Sign Out &amp; Use Another Account</span>
                  </button>
                </div>
              </div>
            ) : (
              <>
                {/* Mode Switcher */}
                <div
                  role="tablist"
                  aria-label="Authentication mode"
                  className="flex flex-wrap gap-2 border-b border-[#1F2937] pb-4"
                >
                  {authStatus.needsAdminBootstrap && (
                    <button
                      type="button"
                      role="tab"
                      aria-selected={mode === 'bootstrap'}
                      onClick={() => switchMode('bootstrap')}
                      className={`inline-flex h-9 items-center gap-1.5 rounded-full border px-4 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                        mode === 'bootstrap'
                          ? 'border-[#06B6D4] bg-cyan-500/15 text-cyan-300'
                          : 'border-[#1F2937] bg-[#0B0F19] text-slate-400 hover:border-slate-600 hover:text-slate-200'
                      }`}
                    >
                      <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>First-Run Admin</span>
                    </button>
                  )}

                  <button
                    type="button"
                    role="tab"
                    aria-selected={mode === 'login'}
                    onClick={() => switchMode('login')}
                    className={`inline-flex h-9 items-center gap-1.5 rounded-full border px-4 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                      mode === 'login'
                        ? 'border-[#06B6D4] bg-cyan-500/15 text-cyan-300'
                        : 'border-[#1F2937] bg-[#0B0F19] text-slate-400 hover:border-slate-600 hover:text-slate-200'
                    }`}
                  >
                    <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Sign In</span>
                  </button>

                  <button
                    type="button"
                    role="tab"
                    aria-selected={mode === 'signup'}
                    onClick={() => switchMode('signup')}
                    className={`inline-flex h-9 items-center gap-1.5 rounded-full border px-4 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                      mode === 'signup'
                        ? 'border-[#06B6D4] bg-cyan-500/15 text-cyan-300'
                        : 'border-[#1F2937] bg-[#0B0F19] text-slate-400 hover:border-slate-600 hover:text-slate-200'
                    }`}
                  >
                    <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Sign Up</span>
                  </button>
                </div>

                {statusLoading ? (
                  <div className="py-12 space-y-3" aria-busy="true">
                    <div className="h-5 w-48 animate-pulse rounded bg-[#1F2937]" />
                    <div className="h-10 w-full animate-pulse rounded-lg bg-[#0B0F19]" />
                    <div className="h-10 w-full animate-pulse rounded-lg bg-[#0B0F19]" />
                  </div>
                ) : (
                  <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
                    <div>
                      <h2 className="text-base font-bold text-slate-100">
                        {mode === 'bootstrap'
                          ? 'Initialize First-Run SOC Administrator'
                          : mode === 'signup'
                            ? 'Create Least-Privilege Analyst Account'
                            : mode === 'reset'
                              ? 'Reset Your Password'
                              : 'Sign In to SOC Triage Console'}
                      </h2>
                      <p className="mt-1 text-xs leading-relaxed text-slate-400">
                        {mode === 'bootstrap'
                          ? 'Claim the initial SOC Administrator account via Firebase Auth. Once claimed, this setup locks permanently and all future sign-ups receive Tier-1 Analyst access.'
                          : mode === 'signup'
                            ? 'New registrations require email verification and are always provisioned as Tier-1 Analyst (minimum privilege).'
                            : mode === 'reset'
                              ? 'Enter your corporate email address to receive a Firebase password reset link.'
                              : 'Authenticate via Firebase Auth. Your ID token is cryptographically verified by the backend on every request.'}
                      </p>
                    </div>

                    {mode === 'signup' && (
                      <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/5 px-3.5 py-2.5 text-xs text-cyan-200">
                        <span className="font-semibold text-cyan-300">
                          Least-Privilege Provisioning:{' '}
                        </span>
                        New sign-ups always start as{' '}
                        <span className="font-mono font-semibold">Tier-1 Analyst</span>.
                        Raw SIEM queries, containment commands, and policy edits require SOC Admin elevation.
                      </div>
                    )}

                    {infoNotice && (
                      <div className="flex items-start gap-2.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-200">
                        <CheckCircle2
                          className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400"
                          aria-hidden="true"
                        />
                        <span>{infoNotice}</span>
                      </div>
                    )}

                    {error && (
                      <div
                        role="alert"
                        className="flex items-start gap-2.5 rounded-lg border border-red-500/40 bg-red-950/35 px-3.5 py-2.5 text-xs text-red-200"
                      >
                        <AlertOctagon
                          className="mt-0.5 h-4 w-4 shrink-0 text-red-400"
                          aria-hidden="true"
                        />
                        <span>{error}</span>
                      </div>
                    )}

                    {(mode === 'bootstrap' || mode === 'signup') && (
                      <div>
                        <label
                          htmlFor="auth-full-name"
                          className="mb-1.5 block text-xs font-semibold text-slate-300"
                        >
                          Full Name
                        </label>
                        <input
                          id="auth-full-name"
                          type="text"
                          autoComplete="name"
                          required
                          value={fullName}
                          onChange={(e) => setFullName(e.target.value)}
                          placeholder={
                            mode === 'bootstrap' ? 'e.g. Elena Vance' : 'e.g. Alex Rivera'
                          }
                          className="w-full rounded-lg border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-[#06B6D4] focus:outline-none focus:ring-1 focus:ring-[#06B6D4]"
                        />
                      </div>
                    )}

                    <div>
                      <label
                        htmlFor="auth-email"
                        className="mb-1.5 block text-xs font-semibold text-slate-300"
                      >
                        Corporate Email
                      </label>
                      <input
                        id="auth-email"
                        type="email"
                        autoComplete="email"
                        required
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder={
                          mode === 'bootstrap'
                            ? 'soc-admin@acmecorp.com'
                            : 'analyst@acmecorp.com'
                        }
                        className="w-full rounded-lg border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-[#06B6D4] focus:outline-none focus:ring-1 focus:ring-[#06B6D4]"
                      />
                    </div>

                    {mode !== 'reset' && (
                      <div>
                        <div className="mb-1.5 flex items-center justify-between">
                          <label
                            htmlFor="auth-password"
                            className="block text-xs font-semibold text-slate-300"
                          >
                            Password
                          </label>
                          {mode === 'login' && (
                            <button
                              type="button"
                              onClick={() => switchMode('reset')}
                              className="text-xs font-medium text-cyan-400 hover:text-cyan-300 cursor-pointer"
                            >
                              Forgot password?
                            </button>
                          )}
                        </div>
                        <div className="relative">
                          <input
                            id="auth-password"
                            type={showPassword ? 'text' : 'password'}
                            autoComplete={
                              mode === 'login' ? 'current-password' : 'new-password'
                            }
                            required
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            placeholder={
                              mode === 'login'
                                ? 'Enter your password'
                                : 'Minimum 10 chars, upper, lower & digit'
                            }
                            className="w-full rounded-lg border border-[#1F2937] bg-[#0B0F19] py-2.5 pl-3.5 pr-10 text-sm text-slate-100 placeholder:text-slate-500 focus:border-[#06B6D4] focus:outline-none focus:ring-1 focus:ring-[#06B6D4]"
                          />
                          <button
                            type="button"
                            onClick={() => setShowPassword((prev) => !prev)}
                            aria-label={showPassword ? 'Hide password' : 'Show password'}
                            className="absolute inset-y-0 right-2.5 flex items-center text-slate-400 hover:text-slate-200 cursor-pointer"
                          >
                            {showPassword ? (
                              <EyeOff className="h-4 w-4" aria-hidden="true" />
                            ) : (
                              <Eye className="h-4 w-4" aria-hidden="true" />
                            )}
                          </button>
                        </div>
                      </div>
                    )}

                    {(mode === 'bootstrap' || mode === 'signup') && (
                      <>
                        <div>
                          <label
                            htmlFor="auth-confirm-password"
                            className="mb-1.5 block text-xs font-semibold text-slate-300"
                          >
                            Confirm Password
                          </label>
                          <input
                            id="auth-confirm-password"
                            type={showPassword ? 'text' : 'password'}
                            autoComplete="new-password"
                            required
                            value={confirmPassword}
                            onChange={(e) => setConfirmPassword(e.target.value)}
                            placeholder="Re-enter your password"
                            className="w-full rounded-lg border border-[#1F2937] bg-[#0B0F19] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-[#06B6D4] focus:outline-none focus:ring-1 focus:ring-[#06B6D4]"
                          />
                        </div>

                        <div className="grid grid-cols-2 gap-1.5 rounded-lg border border-[#1F2937] bg-[#0B0F19] p-3 text-[11px]">
                          {[
                            { ok: pwChecks.length, label: '10+ characters' },
                            { ok: pwChecks.upper, label: 'Uppercase letter' },
                            { ok: pwChecks.lower, label: 'Lowercase letter' },
                            { ok: pwChecks.digit, label: 'At least 1 number' },
                          ].map((item) => (
                            <div
                              key={item.label}
                              className={`flex items-center gap-1.5 ${
                                item.ok ? 'text-emerald-400' : 'text-slate-500'
                              }`}
                            >
                              <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
                              <span>{item.label}</span>
                            </div>
                          ))}
                        </div>
                      </>
                    )}

                    <button
                      type="submit"
                      disabled={submitting}
                      className="mt-2 inline-flex h-11 w-full items-center justify-center gap-2 rounded-full bg-[#06B6D4] px-5 text-sm font-bold text-[#0B0F19] transition-colors hover:bg-cyan-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#06B6D4] disabled:cursor-not-allowed disabled:opacity-60 cursor-pointer"
                    >
                      <Lock className="h-4 w-4" aria-hidden="true" />
                      <span>
                        {submitting
                          ? 'Authenticating...'
                          : mode === 'bootstrap'
                            ? 'Claim SOC Administrator with Email'
                            : mode === 'signup'
                              ? 'Create Tier-1 Analyst Account'
                              : mode === 'reset'
                                ? 'Send Password Reset Email'
                                : 'Sign In with Email'}
                      </span>
                    </button>

                    {mode === 'reset' ? (
                      <button
                        type="button"
                        onClick={() => switchMode('login')}
                        className="w-full text-center text-xs font-medium text-slate-400 hover:text-cyan-300 transition-colors cursor-pointer"
                      >
                        Back to Sign In
                      </button>
                    ) : (
                      <>
                        <div className="relative flex items-center py-1">
                          <div className="flex-grow border-t border-[#1F2937]" />
                          <span className="mx-3 shrink-0 text-[11px] font-medium text-slate-500">
                            or authenticate with Google SSO
                          </span>
                          <div className="flex-grow border-t border-[#1F2937]" />
                        </div>

                        <button
                          type="button"
                          disabled={submitting}
                          onClick={() => void handleGoogleSignIn()}
                          className="inline-flex h-10 w-full items-center justify-center gap-2.5 rounded-full border border-[#1F2937] bg-[#0B0F19] px-5 text-xs font-semibold text-slate-100 transition-colors hover:border-cyan-500/50 hover:text-cyan-200 disabled:cursor-not-allowed disabled:opacity-60 cursor-pointer"
                        >
                          <svg
                            className="h-4 w-4 shrink-0"
                            viewBox="0 0 24 24"
                            aria-hidden="true"
                          >
                            <path
                              fill="#4285F4"
                              d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"
                            />
                            <path
                              fill="#34A853"
                              d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09C3.26 21.3 7.31 24 12 24z"
                            />
                            <path
                              fill="#FBBC05"
                              d="M5.27 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62H1.29A11.99 11.99 0 0 0 0 12c0 1.94.46 3.77 1.29 5.38l3.98-3.09z"
                            />
                            <path
                              fill="#EA4335"
                              d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"
                            />
                          </svg>
                          <span>
                            {mode === 'bootstrap'
                              ? 'Claim SOC Admin with Google'
                              : 'Continue with Google'}
                          </span>
                        </button>
                      </>
                    )}
                  </form>
                )}
              </>
            )}

            {onEnterDemoMode && (
              <div className="mt-5 border-t border-[#1F2937] pt-5">
                <div className="rounded-lg border border-cyan-500/25 bg-[#0B0F19] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-xs font-bold text-slate-100">
                      Read-Only Portfolio Demo Mode
                    </p>
                    <span className="rounded-full border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
                      5 Synthetic .example Cases
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                    Inspect Credential Phishing, CEO Gift-Card BEC, Vendor Invoice Redirection, Prompt-Injection Evasion, and Legitimate Marketing (SPF Softfail) strictly in browser memory — zero live Gemini quota or database access.
                  </p>
                  <button
                    type="button"
                    onClick={onEnterDemoMode}
                    className="mt-3 inline-flex h-9 w-full items-center justify-center gap-2 rounded-full border border-cyan-500/45 bg-cyan-500/10 px-4 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/20 cursor-pointer"
                  >
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Launch Read-Only Portfolio Demo</span>
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Right Column: Principle of Least Privilege Access Matrix */}
          <div className="lg:col-span-6 rounded-xl border border-[#1F2937] bg-[#111827] p-6">
            <div className="border-b border-[#1F2937] pb-4">
              <h2 className="text-sm font-bold text-slate-100">
                Principle of Least Privilege (RBAC) Matrix
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                Firebase authenticates identity; the Express backend independently enforces role clearance, case isolation, and organization boundaries on every API request.
              </p>
            </div>

            <div className="mt-4 space-y-3.5">
              {ROLE_ORDER.map((roleKey) => {
                const meta = ROLE_METADATA[roleKey];
                return (
                  <div
                    key={roleKey}
                    className="rounded-lg border border-[#1F2937] bg-[#0B0F19] p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-bold text-slate-100">
                        {meta.label}
                      </span>
                      <span
                        className={`inline-flex items-center rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold ${ROLE_ACCENT[roleKey]}`}
                      >
                        {meta.clearanceLevel}
                      </span>
                    </div>

                    <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                      {meta.summary}
                    </p>

                    <div className="mt-3 grid grid-cols-1 gap-2 border-t border-[#1F2937] pt-2.5 sm:grid-cols-2">
                      <ul className="space-y-1 text-[11px] text-slate-300">
                        {meta.capabilities.map((cap) => (
                          <li key={cap} className="flex items-start gap-1.5">
                            <span
                              className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400"
                              aria-hidden="true"
                            />
                            <span>{cap}</span>
                          </li>
                        ))}
                      </ul>
                      <ul className="space-y-1 text-[11px] text-slate-400">
                        {meta.restrictions.map((res) => (
                          <li key={res} className="flex items-start gap-1.5">
                            <span
                              className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-slate-600"
                              aria-hidden="true"
                            />
                            <span>{res}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
