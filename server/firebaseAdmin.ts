import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  cert,
  getApp,
  getApps,
  initializeApp,
  type App,
  type ServiceAccount,
} from 'firebase-admin/app';
import { getAuth, type DecodedIdToken } from 'firebase-admin/auth';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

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

function loadProjectIdFromAppletConfig(): string {
  try {
    const configPath = path.resolve(__dirname, '../firebase-applet-config.json');
    if (fs.existsSync(configPath)) {
      const parsed = JSON.parse(fs.readFileSync(configPath, 'utf8')) as {
        projectId?: string;
      };
      if (parsed.projectId && parsed.projectId !== 'remixed-project-id') {
        return parsed.projectId;
      }
    }
  } catch {
    // Fallback to environment variable
  }
  return '';
}

export function getFirebaseProjectId(): string {
  const envId = (process.env.FIREBASE_PROJECT_ID ?? '').trim();
  if (envId) return envId;
  return loadProjectIdFromAppletConfig();
}

let cachedAdminApp: App | null = null;
let hasServiceAccountCredential = false;

function getFirebaseAdminApp(): App {
  if (cachedAdminApp) return cachedAdminApp;
  if (getApps().length > 0) {
    cachedAdminApp = getApp();
    return cachedAdminApp;
  }

  const projectId = getFirebaseProjectId();
  if (!projectId) {
    throw new TokenVerificationError(
      'CONFIG_ERROR',
      'Firebase projectId is not configured. Run Firebase setup or set FIREBASE_PROJECT_ID.'
    );
  }

  // Optional server-only service account JSON for external self-hosted deployments
  // (never required in AI Studio for verifyIdToken(token), which needs no IAM)
  const rawServiceAccount = (process.env.FIREBASE_SERVICE_ACCOUNT_JSON ?? '').trim();
  if (rawServiceAccount) {
    try {
      const parsed = JSON.parse(rawServiceAccount) as ServiceAccount;
      cachedAdminApp = initializeApp({
        credential: cert(parsed),
        projectId: parsed.projectId || projectId,
      });
      hasServiceAccountCredential = true;
      return cachedAdminApp;
    } catch {
      throw new TokenVerificationError(
        'CONFIG_ERROR',
        'FIREBASE_SERVICE_ACCOUNT_JSON is not valid JSON.'
      );
    }
  }

  // Default path: initialize with projectId only — verifyIdToken(token) validates
  // cryptographic RS256 signatures against Google public keys with zero IAM needed.
  cachedAdminApp = initializeApp({ projectId });
  hasServiceAccountCredential = false;
  return cachedAdminApp;
}

export async function verifyFirebaseIdToken(
  idToken: string
): Promise<VerifiedFirebaseToken> {
  if (!idToken || typeof idToken !== 'string' || idToken.split('.').length !== 3) {
    throw new TokenVerificationError('INVALID', 'Malformed Firebase ID token.');
  }

  const app = getFirebaseAdminApp();
  const adminAuth = getAuth(app);

  // Only invoke upstream checkRevoked when a service account credential is explicitly
  // configured (outside Starter Tier); our server-side revocation ledger also enforces
  // instant logout & suspension revocation on every project regardless of IAM.
  const checkRevokedUpstream =
    hasServiceAccountCredential && process.env.FIREBASE_CHECK_REVOKED !== 'false';

  let decoded: DecodedIdToken;
  try {
    decoded = await adminAuth.verifyIdToken(idToken, checkRevokedUpstream);
  } catch (err: unknown) {
    const firebaseErr = err as { code?: string; message?: string };
    const code = firebaseErr?.code ?? '';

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
