import {
  cert,
  getApp,
  getApps,
  initializeApp,
  type App,
  type ServiceAccount,
} from 'firebase-admin/app';
import { getAuth, type DecodedIdToken } from 'firebase-admin/auth';
import firebaseConfig from '../firebase-applet-config.json' with { type: 'json' };

export interface VerifiedFirebaseToken {
  uid: string;
  email: string;
  emailVerified: boolean;
  name?: string;
  authTime: number;
  iat: number;
  exp: number;
  signInProvider?: string;
}

export type TokenVerificationErrorCode = 'EXPIRED' | 'REVOKED' | 'INVALID' | 'CONFIG_ERROR';

export class TokenVerificationError extends Error {
  readonly code: TokenVerificationErrorCode;

  constructor(code: TokenVerificationErrorCode, message: string) {
    super(message);
    this.name = 'TokenVerificationError';
    this.code = code;
  }
}

export type TokenVerifier = (idToken: string) => Promise<VerifiedFirebaseToken>;

export interface ParsedFirebaseAdminConfig {
  mode: 'service_account' | 'project_id_only';
  projectId: string;
  serviceAccount: ServiceAccount | null;
  upstreamCheckRevokedEnabled: boolean;
}

export interface FirebaseAdminConfigStatus {
  ok: boolean;
  mode: 'service_account' | 'project_id_only' | 'invalid';
  projectId: string;
  upstreamCheckRevokedEnabled: boolean;
  configError?: string;
}

export interface FirebaseConfigEnvInput {
  APPLET_ID?: string;
  FIREBASE_PROJECT_ID?: string;
  FIREBASE_SERVICE_ACCOUNT_JSON?: unknown;
  FIREBASE_CHECK_REVOKED?: string;
  NODE_ENV?: string;
}

const SIMPLE_EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DEFAULT_FIREBASE_PROJECT_ID = 'basic-park-0q7xb';
// Official Google Cloud / Firebase project ID format: 6-30 lowercase alphanumeric chars or hyphens
const VALID_GCP_PROJECT_ID_REGEX = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const PEM_KEY_REGEX =
  /^-----BEGIN (?:RSA )?PRIVATE KEY-----\n([A-Za-z0-9+/=\n]{64,})\n-----END (?:RSA )?PRIVATE KEY-----$/;

let loggedStaleProjectIdWarning = false;
let loggedStaleServiceAccountWarning = false;

function isStaleNonJsonPlaceholder(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  // Short non-JSON tokens (e.g., "07") injected by stale runtime secrets, never genuine JSON or base64 blobs
  return trimmed.length > 0 && trimmed.length < 16 && !/[{}"'[\]:]/.test(trimmed);
}

function getAppletProjectId(): string {
  const staticId =
    typeof firebaseConfig?.projectId === 'string' ? firebaseConfig.projectId.trim() : '';
  if (staticId && staticId !== 'remixed-project-id' && VALID_GCP_PROJECT_ID_REGEX.test(staticId)) {
    return staticId;
  }
  return DEFAULT_FIREBASE_PROJECT_ID;
}

/**
 * Escapes raw unescaped newlines inside JSON double-quoted string literals only,
 * recovering multi-line private_key values pasted directly into environment variables.
 */
function escapeRawNewlinesInJsonStrings(input: string): string {
  let out = '';
  let inString = false;
  let escaped = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inString) {
      if (escaped) {
        out += ch;
        escaped = false;
      } else if (ch === '\\') {
        out += ch;
        escaped = true;
      } else if (ch === '"') {
        out += ch;
        inString = false;
      } else if (ch === '\r') {
        if (input[i + 1] === '\n') {
          i += 1;
        }
        out += '\\n';
      } else if (ch === '\n') {
        out += '\\n';
      } else {
        out += ch;
      }
    } else {
      if (ch === '"') {
        inString = true;
      }
      out += ch;
    }
  }
  return out;
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function parseRawServiceAccountObject(rawInput: unknown): Record<string, unknown> {
  if (isPlainObject(rawInput)) {
    return rawInput;
  }

  if (typeof rawInput !== 'string') {
    throw new TokenVerificationError(
      'CONFIG_ERROR',
      'FIREBASE_SERVICE_ACCOUNT_JSON is not valid JSON. Provide a valid Firebase service-account JSON object or unset FIREBASE_SERVICE_ACCOUNT_JSON in Google AI Studio.'
    );
  }

  // Trim whitespace and optional UTF-8 BOM
  let candidate = rawInput.replace(/^\uFEFF/, '').trim();

  // Unwrap accidental outer single quotes or backticks around a JSON object or base64 payload
  if (
    candidate.length >= 2 &&
    ((candidate.startsWith("'") && candidate.endsWith("'")) ||
      (candidate.startsWith('`') && candidate.endsWith('`')))
  ) {
    candidate = candidate.slice(1, -1).trim();
  }

  // Unwrap accidental outer double quotes around raw unescaped JSON (e.g. "{"type":"service_account",...}")
  if (candidate.length >= 4 && candidate.startsWith('"{') && candidate.endsWith('}"')) {
    candidate = candidate.slice(1, -1).trim();
  }

  const attempts: Array<() => unknown> = [
    () => {
      const first = JSON.parse(candidate) as unknown;
      // Handle double-encoded JSON strings (e.g. "\"{\\\"type\\\":...}\"")
      if (typeof first === 'string' && first.trim().startsWith('{')) {
        return JSON.parse(first.trim()) as unknown;
      }
      return first;
    },
    () => {
      const escaped = escapeRawNewlinesInJsonStrings(candidate);
      return JSON.parse(escaped) as unknown;
    },
    () => {
      // Handle backslash-escaped JSON object copied without outer quotes (e.g. {\"type\":\"service_account\"...})
      if (candidate.startsWith('{\\"') && candidate.endsWith('}')) {
        const unescaped = candidate.replace(/\\"/g, '"');
        return JSON.parse(escapeRawNewlinesInJsonStrings(unescaped)) as unknown;
      }
      throw new Error('Not backslash-escaped JSON');
    },
    () => {
      // Base64-encoded service account JSON support (standard & URL-safe, optional outer quotes)
      let b64Source = candidate;
      if (
        b64Source.length >= 2 &&
        b64Source.startsWith('"') &&
        b64Source.endsWith('"')
      ) {
        b64Source = b64Source.slice(1, -1).trim();
      }
      const compact = b64Source.replace(/\s+/g, '');
      if (compact.length < 64 || !/^[A-Za-z0-9+/=_-]+$/.test(compact)) {
        throw new Error('Not base64');
      }
      const standardB64 = compact.replace(/-/g, '+').replace(/_/g, '/');
      const decoded = Buffer.from(standardB64, 'base64').toString('utf8').replace(/^\uFEFF/, '').trim();
      if (!decoded.startsWith('{') && !decoded.startsWith('"')) {
        throw new Error('Decoded base64 is not a JSON object');
      }
      try {
        const parsed = JSON.parse(decoded) as unknown;
        if (typeof parsed === 'string' && parsed.trim().startsWith('{')) {
          return JSON.parse(parsed.trim()) as unknown;
        }
        return parsed;
      } catch {
        return JSON.parse(escapeRawNewlinesInJsonStrings(decoded)) as unknown;
      }
    },
  ];

  for (const attempt of attempts) {
    try {
      const parsed = attempt();
      if (isPlainObject(parsed)) {
        return parsed;
      }
    } catch {
      // Try next safe parsing strategy
    }
  }

  throw new TokenVerificationError(
    'CONFIG_ERROR',
    'FIREBASE_SERVICE_ACCOUNT_JSON is not valid JSON. Provide a valid Firebase service-account JSON object (raw or Base64-encoded), or remove FIREBASE_SERVICE_ACCOUNT_JSON to use automatic project-ID token verification.'
  );
}

/**
 * Normalizes escaped or raw newline characters inside a PEM private key and validates its structure.
 * Never logs or includes the private key in any thrown error message.
 */
export function normalizeAndValidatePrivateKey(rawKey: unknown): string {
  if (typeof rawKey !== 'string' || rawKey.trim().length === 0) {
    throw new TokenVerificationError(
      'CONFIG_ERROR',
      'FIREBASE_SERVICE_ACCOUNT_JSON is missing required field: private_key.'
    );
  }

  let normalized = rawKey.trim();
  // Unwrap accidental surrounding quotes inside the private_key value
  if (
    (normalized.startsWith('"') && normalized.endsWith('"')) ||
    (normalized.startsWith("'") && normalized.endsWith("'"))
  ) {
    normalized = normalized.slice(1, -1).trim();
  }

  // Convert double-escaped or single-escaped newline tokens into real LF newlines
  normalized = normalized
    .replace(/\\\\r\\\\n/g, '\n')
    .replace(/\\\\n/g, '\n')
    .replace(/\\r\\n/g, '\n')
    .replace(/\\n/g, '\n')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .join('\n')
    .trim();

  // If the PEM header/footer were collapsed onto one line with spaces instead of newlines, reject
  // so malformed keys are caught clearly rather than failing cryptically in OpenSSL
  if (!PEM_KEY_REGEX.test(normalized)) {
    throw new TokenVerificationError(
      'CONFIG_ERROR',
      'FIREBASE_SERVICE_ACCOUNT_JSON contains an invalid private_key format. Ensure PEM BEGIN/END markers and \\n newline escapes are intact.'
    );
  }

  return `${normalized}\n`;
}

/**
 * Resolves and validates Firebase Admin SDK configuration from environment variables
 * and firebase-applet-config.json without exposing any private key material.
 */
export function resolveFirebaseAdminConfig(
  env: FirebaseConfigEnvInput = process.env,
  appletProjectIdOverride?: string
): ParsedFirebaseAdminConfig {
  const appletProjectId =
    appletProjectIdOverride !== undefined ? appletProjectIdOverride.trim() : getAppletProjectId();
  const envProjectId =
    typeof env.FIREBASE_PROJECT_ID === 'string' ? env.FIREBASE_PROJECT_ID.trim() : '';
  const isAiStudioRuntime =
    typeof env.APPLET_ID === 'string' && env.APPLET_ID.trim().length > 0;

  let effectiveProjectId = appletProjectId;

  if (envProjectId) {
    const envIsValidGcpProjectId = VALID_GCP_PROJECT_ID_REGEX.test(envProjectId);

    if (appletProjectId && envProjectId !== appletProjectId) {
      // If a genuinely configured Firebase project ID override conflicts with firebase-applet-config.json,
      // ALWAYS reject it clearly. In Google AI Studio runtime only, if the container injects a stale
      // non-GCP placeholder (e.g. "07") while firebase-applet-config.json provides the authoritative
      // project ID, ignore the invalid placeholder and enforce the configured applet project ID.
      if (!envIsValidGcpProjectId && isAiStudioRuntime) {
        if (!loggedStaleProjectIdWarning) {
          loggedStaleProjectIdWarning = true;
          console.warn(
            `[Firebase Admin] Ignoring invalid non-GCP FIREBASE_PROJECT_ID placeholder in AI Studio runtime; using authoritative project "${appletProjectId}" from firebase-applet-config.json.`
          );
        }
      } else {
        throw new TokenVerificationError(
          'CONFIG_ERROR',
          `Firebase project ID mismatch: FIREBASE_PROJECT_ID ("${envProjectId}") does not match the configured Firebase project ID ("${appletProjectId}").`
        );
      }
    } else if (!appletProjectId) {
      if (!envIsValidGcpProjectId) {
        throw new TokenVerificationError(
          'CONFIG_ERROR',
          `Invalid FIREBASE_PROJECT_ID ("${envProjectId}"). Provide a valid Google Cloud / Firebase project ID.`
        );
      }
      effectiveProjectId = envProjectId;
    }
  }

  if (!effectiveProjectId || !VALID_GCP_PROJECT_ID_REGEX.test(effectiveProjectId)) {
    throw new TokenVerificationError(
      'CONFIG_ERROR',
      'Firebase projectId is not configured. Ensure firebase-applet-config.json contains a valid projectId or set FIREBASE_PROJECT_ID.'
    );
  }

  const rawServiceAccount = env.FIREBASE_SERVICE_ACCOUNT_JSON;
  const isUnset =
    rawServiceAccount === undefined ||
    rawServiceAccount === null ||
    (typeof rawServiceAccount === 'string' && rawServiceAccount.trim() === '');

  const isStaleAiStudioServiceAccountPlaceholder =
    isAiStudioRuntime && Boolean(appletProjectId) && isStaleNonJsonPlaceholder(rawServiceAccount);

  if (isStaleAiStudioServiceAccountPlaceholder && !loggedStaleServiceAccountWarning) {
    loggedStaleServiceAccountWarning = true;
    console.warn(
      `[Firebase Admin] Ignoring stale non-JSON FIREBASE_SERVICE_ACCOUNT_JSON placeholder in AI Studio runtime; using project-ID token verification for "${effectiveProjectId}".`
    );
  }

  if (isUnset || isStaleAiStudioServiceAccountPlaceholder) {
    // Supported AI Studio path: verifyIdToken(token) validates RS256 signatures against Google's
    // public certificates using projectId only (no IAM or service-account key file required),
    // paired with PostgreSQL-backed revocation enforcement in authStore.ts.
    return {
      mode: 'project_id_only',
      projectId: effectiveProjectId,
      serviceAccount: null,
      upstreamCheckRevokedEnabled: false,
    };
  }

  const parsedObj = parseRawServiceAccountObject(rawServiceAccount);

  // Detect common misconfiguration: pasting the Firebase Web SDK config instead of a service account
  if (
    ('apiKey' in parsedObj || 'authDomain' in parsedObj || 'messagingSenderId' in parsedObj) &&
    !('private_key' in parsedObj || 'privateKey' in parsedObj)
  ) {
    throw new TokenVerificationError(
      'CONFIG_ERROR',
      'FIREBASE_SERVICE_ACCOUNT_JSON contains a Firebase Web SDK configuration instead of a Firebase Admin service account. Do not use web API config as a service account; either provide a service-account JSON or remove FIREBASE_SERVICE_ACCOUNT_JSON.'
    );
  }

  const saProjectIdRaw = parsedObj.project_id ?? parsedObj.projectId;
  const saProjectId = typeof saProjectIdRaw === 'string' ? saProjectIdRaw.trim() : '';
  if (!saProjectId) {
    throw new TokenVerificationError(
      'CONFIG_ERROR',
      'FIREBASE_SERVICE_ACCOUNT_JSON is missing required field: project_id.'
    );
  }

  const saClientEmailRaw = parsedObj.client_email ?? parsedObj.clientEmail;
  const saClientEmail = typeof saClientEmailRaw === 'string' ? saClientEmailRaw.trim() : '';
  if (!saClientEmail || !SIMPLE_EMAIL_REGEX.test(saClientEmail)) {
    throw new TokenVerificationError(
      'CONFIG_ERROR',
      'FIREBASE_SERVICE_ACCOUNT_JSON is missing a valid required field: client_email.'
    );
  }

  const normalizedPrivateKey = normalizeAndValidatePrivateKey(
    parsedObj.private_key ?? parsedObj.privateKey
  );

  if (saProjectId !== effectiveProjectId) {
    throw new TokenVerificationError(
      'CONFIG_ERROR',
      `Firebase project ID mismatch: service account project_id ("${saProjectId}") does not match the configured Firebase project ("${effectiveProjectId}").`
    );
  }

  // Never allow checkRevoked protection to be disabled in production when a service account is active
  const isProd = env.NODE_ENV === 'production';
  const upstreamCheckRevokedEnabled = isProd
    ? true
    : env.FIREBASE_CHECK_REVOKED !== 'false';

  return {
    mode: 'service_account',
    projectId: effectiveProjectId,
    serviceAccount: {
      projectId: saProjectId,
      clientEmail: saClientEmail,
      privateKey: normalizedPrivateKey,
    },
    upstreamCheckRevokedEnabled,
  };
}

export function getFirebaseProjectId(): string {
  const appletId = getAppletProjectId();
  if (appletId) return appletId;
  return (process.env.FIREBASE_PROJECT_ID ?? '').trim();
}

export function getFirebaseAdminConfigStatus(
  env: FirebaseConfigEnvInput = process.env
): FirebaseAdminConfigStatus {
  try {
    const resolved = resolveFirebaseAdminConfig(env);
    return {
      ok: true,
      mode: resolved.mode,
      projectId: resolved.projectId,
      upstreamCheckRevokedEnabled: resolved.upstreamCheckRevokedEnabled,
    };
  } catch (err: unknown) {
    const message =
      err instanceof TokenVerificationError
        ? err.message
        : 'Firebase Admin SDK configuration is invalid.';
    return {
      ok: false,
      mode: 'invalid',
      projectId: getFirebaseProjectId(),
      upstreamCheckRevokedEnabled: false,
      configError: message,
    };
  }
}

let cachedAdminApp: App | null = null;
let cachedConfig: ParsedFirebaseAdminConfig | null = null;

export function getFirebaseAdminApp(
  env: FirebaseConfigEnvInput = process.env
): { app: App; config: ParsedFirebaseAdminConfig } {
  const config = resolveFirebaseAdminConfig(env);

  if (cachedAdminApp && cachedConfig) {
    return { app: cachedAdminApp, config: cachedConfig };
  }

  if (getApps().length > 0) {
    cachedAdminApp = getApp();
    cachedConfig = config;
    return { app: cachedAdminApp, config: cachedConfig };
  }

  if (config.serviceAccount) {
    try {
      cachedAdminApp = initializeApp({
        credential: cert(config.serviceAccount),
        projectId: config.projectId,
      });
      cachedConfig = config;
      return { app: cachedAdminApp, config: cachedConfig };
    } catch {
      // Never log or forward raw key/cert internals
      throw new TokenVerificationError(
        'CONFIG_ERROR',
        'Failed to initialize Firebase Admin SDK with FIREBASE_SERVICE_ACCOUNT_JSON. Verify the private_key and service-account credentials.'
      );
    }
  }

  // Default AI Studio path: initialize once with projectId only — verifyIdToken(token)
  // validates cryptographic RS256 signatures against Google public keys with zero IAM needed.
  cachedAdminApp = initializeApp({ projectId: config.projectId });
  cachedConfig = config;
  return { app: cachedAdminApp, config: cachedConfig };
}

/**
 * Resets cached references for isolated unit testing only.
 */
export function resetFirebaseAdminCacheForTesting(): void {
  cachedAdminApp = null;
  cachedConfig = null;
}

export async function verifyFirebaseIdToken(
  idToken: string
): Promise<VerifiedFirebaseToken> {
  if (!idToken || typeof idToken !== 'string' || idToken.split('.').length !== 3) {
    throw new TokenVerificationError('INVALID', 'Malformed Firebase ID token.');
  }

  const { app, config } = getFirebaseAdminApp();
  const adminAuth = getAuth(app);

  let decoded: DecodedIdToken;
  try {
    decoded = await adminAuth.verifyIdToken(idToken, config.upstreamCheckRevokedEnabled);
  } catch (err: unknown) {
    const firebaseErr = err as { code?: string; message?: string };
    const code = firebaseErr?.code ?? '';
    const message = typeof firebaseErr?.message === 'string' ? firebaseErr.message : '';

    if (code === 'auth/id-token-expired') {
      throw new TokenVerificationError(
        'EXPIRED',
        'Firebase session token has expired. Please refresh your session or sign in again.'
      );
    }
    if (code === 'auth/id-token-revoked' || code === 'auth/user-disabled') {
      throw new TokenVerificationError(
        'REVOKED',
        'Firebase session has been revoked or disabled. Please sign in again.'
      );
    }
    if (
      code === 'app/invalid-credential' ||
      code === 'auth/invalid-credential' ||
      code === 'auth/insufficient-permission' ||
      code === 'auth/project-not-found' ||
      /invalid_grant|DECODER routines|Could not load the default credentials|PERMISSION_DENIED/i.test(
        message
      )
    ) {
      console.error(
        JSON.stringify({
          level: 'error',
          component: 'firebase-admin',
          code: 'FIREBASE_CREDENTIAL_ERROR',
          firebaseCode: code || 'unknown',
          timestamp: new Date().toISOString(),
        })
      );
      throw new TokenVerificationError(
        'CONFIG_ERROR',
        'Firebase Admin SDK credentials are invalid or lack permission to verify sessions. Check FIREBASE_SERVICE_ACCOUNT_JSON.'
      );
    }
    console.error(`[Firebase Admin] verifyIdToken rejected token (${code || 'unknown'}).`);
    throw new TokenVerificationError(
      'INVALID',
      'Invalid Firebase ID token. Authentication rejected.'
    );
  }

  const email = (decoded.email ?? '').trim().toLowerCase();
  if (!decoded.uid || !email) {
    throw new TokenVerificationError(
      'INVALID',
      'Firebase token is missing required uid or email claims.'
    );
  }

  return {
    uid: decoded.uid,
    email,
    emailVerified: Boolean(decoded.email_verified),
    name: typeof decoded.name === 'string' ? decoded.name.trim() : undefined,
    authTime: typeof decoded.auth_time === 'number' ? decoded.auth_time : decoded.iat,
    iat: decoded.iat,
    exp: decoded.exp,
    signInProvider: decoded.firebase?.sign_in_provider,
  };
}
