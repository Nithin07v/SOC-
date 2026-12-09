import crypto from 'node:crypto';
import { and, desc, eq, gte, inArray, lt } from 'drizzle-orm';
import { getDb } from '../src/db/index.ts';
import { ensureSchemaReadyOnDemand, isUndefinedSchemaError } from '../src/db/init.ts';
import {
  analystNotes,
  auditLogs,
  organizations,
  revokedTokens,
  socCases,
  users,
} from '../src/db/schema.ts';
import type {
  AdminUserRecord,
  AnalystNote,
  AuditLogEntry,
  AuthUser,
  Permission,
  UserRole,
} from '../src/types/auth.ts';
import { ROLE_PERMISSIONS } from '../src/types/auth.ts';
import type { CaseStatus, OrganizationContext, TriageReport, VerdictType } from '../src/types/triage.ts';
import { DEFAULT_ORGANIZATION_CONTEXT } from '../src/data/sampleEmails.ts';
import { logStructuredServerError } from './errorDiagnostics.ts';
import type { VerifiedFirebaseToken } from './firebaseAdmin.ts';

export const DEFAULT_ORG_ID = 'org-acmecorp';

export const VALID_CASE_TRANSITIONS: Record<CaseStatus, readonly CaseStatus[]> = {
  NEW: ['IN_PROGRESS'],
  IN_PROGRESS: ['ESCALATED', 'RESOLVED'],
  ESCALATED: ['RESOLVED', 'IN_PROGRESS'],
  RESOLVED: ['CLOSED', 'IN_PROGRESS'],
  CLOSED: [],
};

const VALID_CASE_STATUSES = new Set<CaseStatus>([
  'NEW',
  'IN_PROGRESS',
  'ESCALATED',
  'RESOLVED',
  'CLOSED',
]);

const VALID_VERDICTS = new Set<VerdictType>([
  'MALICIOUS',
  'SUSPICIOUS_BEC',
  'BENIGN',
  'INCONCLUSIVE',
]);

export interface SocCaseRecord {
  id: string;
  orgId: string;
  ownerUid: string;
  ownerEmail: string;
  label: string;
  headers: string;
  body: string;
  fileName?: string;
  status: CaseStatus;
  assignedToUid: string | null;
  assignedToEmail: string | null;
  report: TriageReport;
  analystNotes: AnalystNote[];
  createdAt: string;
  updatedAt: string;
}

const MAX_AUDIT_RETURN_ENTRIES = 250;
const VALID_ROLES = new Set<UserRole>(['tier1_analyst', 'tier2_responder', 'soc_admin']);

export class DatabaseOperationError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'DatabaseOperationError';
  }
}

function wrapDbError(context: string, error: unknown): never {
  logStructuredServerError(`db:${context}`, error);
  throw new DatabaseOperationError('Database operation failed. Please try again later.', {
    cause: error,
  });
}

async function withAutoSchemaInit<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    if (isUndefinedSchemaError(error)) {
      await ensureSchemaReadyOnDemand();
      return await operation();
    }
    throw error;
  }
}

function getEnvAdminEmail(): string {
  return (process.env.SOC_ADMIN_EMAIL ?? '').trim().toLowerCase();
}

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

function toIsoString(val: Date | string | null | undefined): string | undefined {
  if (!val) return undefined;
  return val instanceof Date ? val.toISOString() : new Date(val).toISOString();
}

type DbUserRow = typeof users.$inferSelect;
type DbOrgRow = typeof organizations.$inferSelect;
type DbCaseRow = typeof socCases.$inferSelect;
type DbNoteRow = typeof analystNotes.$inferSelect;

function toAuthUser(record: DbUserRow): AuthUser {
  return {
    id: record.uid,
    uid: record.uid,
    orgId: record.orgId,
    fullName: record.fullName,
    email: record.email,
    emailVerified: record.emailVerified,
    role: record.role,
    status: record.status,
    permissions: [...ROLE_PERMISSIONS[record.role]],
    createdAt: toIsoString(record.createdAt) ?? new Date().toISOString(),
    lastLoginAt: toIsoString(record.lastLoginAt),
  };
}

function toAdminUserRecord(record: DbUserRow): AdminUserRecord {
  return {
    id: record.uid,
    uid: record.uid,
    orgId: record.orgId,
    fullName: record.fullName,
    email: record.email,
    emailVerified: record.emailVerified,
    role: record.role,
    status: record.status,
    createdAt: toIsoString(record.createdAt) ?? new Date().toISOString(),
    lastLoginAt: toIsoString(record.lastLoginAt),
    isEnvManaged: record.isEnvManaged,
  };
}

function toOrgContext(org: DbOrgRow): OrganizationContext {
  return {
    companyDomain: org.companyDomain,
    targetDepartment: org.targetDepartment as OrganizationContext['targetDepartment'],
    vipExecutives: (org.vipExecutives ?? []).map((v) => ({ ...v })),
  };
}

function toAnalystNote(row: DbNoteRow): AnalystNote {
  return {
    id: row.id,
    authorUid: row.authorUid,
    authorEmail: row.authorEmail,
    authorRole: row.authorRole,
    content: row.content,
    createdAt: toIsoString(row.createdAt) ?? new Date().toISOString(),
  };
}

function toSocCaseRecord(row: DbCaseRow, notes: AnalystNote[]): SocCaseRecord {
  return {
    id: row.id,
    orgId: row.orgId,
    ownerUid: row.ownerUid,
    ownerEmail: row.ownerEmail,
    label: row.label,
    headers: row.headers,
    body: row.body,
    fileName: row.fileName ?? undefined,
    status: row.caseStatus ?? 'NEW',
    assignedToUid: row.assignedToUid ?? null,
    assignedToEmail: row.assignedToEmail ?? null,
    report: row.report,
    analystNotes: notes,
    createdAt: toIsoString(row.createdAt) ?? new Date().toISOString(),
    updatedAt: toIsoString(row.updatedAt) ?? new Date().toISOString(),
  };
}

function deriveDisplayName(token: VerifiedFirebaseToken, explicitName?: unknown): string {
  if (typeof explicitName === 'string' && explicitName.trim().length >= 2) {
    return explicitName.trim().slice(0, 80);
  }
  if (token.name && token.name.trim().length >= 2) {
    return token.name.trim().slice(0, 80);
  }
  const localPart = token.email.split('@')[0] || 'SOC Analyst';
  return localPart.slice(0, 80);
}

/**
 * Ensures an organization exists in PostgreSQL without overwriting or discarding
 * existing records (onConflictDoNothing).
 */
export async function ensureOrganization(
  orgId: string,
  name: string,
  context?: OrganizationContext
): Promise<DbOrgRow> {
  try {
    return await withAutoSchemaInit(async () => {
      const db = getDb();
      const initialContext = context
        ? {
            companyDomain: context.companyDomain,
            targetDepartment: context.targetDepartment,
            vipExecutives: context.vipExecutives.map((v) => ({ ...v })),
          }
        : {
            ...DEFAULT_ORGANIZATION_CONTEXT,
            vipExecutives: DEFAULT_ORGANIZATION_CONTEXT.vipExecutives.map((v) => ({ ...v })),
          };

      await db
        .insert(organizations)
        .values({
          id: orgId,
          name,
          companyDomain: initialContext.companyDomain,
          targetDepartment: initialContext.targetDepartment,
          vipExecutives: initialContext.vipExecutives,
          bootstrapLocked: false,
        })
        .onConflictDoNothing({ target: organizations.id });

      const [existing] = await db
        .select()
        .from(organizations)
        .where(eq(organizations.id, orgId))
        .limit(1);

      if (!existing) {
        throw new Error(`Organization "${orgId}" could not be initialized.`);
      }
      return existing;
    });
  } catch (error) {
    wrapDbError('ensureOrganization', error);
  }
}

export async function recordAuditEvent(
  entry: Omit<AuditLogEntry, 'id' | 'timestamp'>
): Promise<void> {
  try {
    await withAutoSchemaInit(async () => {
      const db = getDb();
      await db.insert(auditLogs).values({
        id: crypto.randomUUID(),
        orgId: entry.orgId,
        actorEmail: entry.actorEmail,
        actorRole: entry.actorRole,
        action: entry.action,
        target: entry.target ?? null,
        outcome: entry.outcome,
        details: entry.details,
      });
    });
  } catch (error) {
    wrapDbError('recordAuditEvent', error);
  }
}

export async function getAuditLogForOrg(orgId: string): Promise<AuditLogEntry[]> {
  try {
    const db = getDb();
    const rows = await db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.orgId, orgId))
      .orderBy(desc(auditLogs.timestamp))
      .limit(MAX_AUDIT_RETURN_ENTRIES);

    return rows.map((row) => ({
      id: row.id,
      orgId: row.orgId,
      timestamp: toIsoString(row.timestamp) ?? new Date().toISOString(),
      actorEmail: row.actorEmail,
      actorRole: row.actorRole,
      action: row.action,
      target: row.target ?? undefined,
      outcome: row.outcome,
      details: row.details,
    }));
  } catch (error) {
    wrapDbError('getAuditLogForOrg', error);
  }
}

export async function getAuditLogForCase(orgId: string, caseId: string): Promise<AuditLogEntry[]> {
  try {
    const db = getDb();
    const rows = await db
      .select()
      .from(auditLogs)
      .where(and(eq(auditLogs.orgId, orgId), eq(auditLogs.target, caseId)))
      .orderBy(auditLogs.timestamp)
      .limit(100);

    return rows.map((row) => ({
      id: row.id,
      orgId: row.orgId,
      timestamp: toIsoString(row.timestamp) ?? new Date().toISOString(),
      actorEmail: row.actorEmail,
      actorRole: row.actorRole,
      action: row.action,
      target: row.target ?? undefined,
      outcome: row.outcome,
      details: row.details,
    }));
  } catch (error) {
    wrapDbError('getAuditLogForCase', error);
  }
}

export async function isTokenRevoked(rawToken: string): Promise<boolean> {
  try {
    return await withAutoSchemaInit(async () => {
      const db = getDb();
      const nowSec = Math.floor(Date.now() / 1000);
      const tokenHash = hashToken(rawToken);
      const [row] = await db
        .select({ tokenHash: revokedTokens.tokenHash })
        .from(revokedTokens)
        .where(and(eq(revokedTokens.tokenHash, tokenHash), gte(revokedTokens.expiresAtSec, nowSec)))
        .limit(1);
      return Boolean(row);
    });
  } catch (error) {
    wrapDbError('isTokenRevoked', error);
  }
}

export async function revokeRawToken(
  rawToken: string,
  uid: string,
  expSec: number
): Promise<void> {
  try {
    const db = getDb();
    const nowSec = Math.floor(Date.now() / 1000);
    const tokenHash = hashToken(rawToken);

    // Opportunistically prune already-expired token hashes
    await db.delete(revokedTokens).where(lt(revokedTokens.expiresAtSec, nowSec));

    await db
      .insert(revokedTokens)
      .values({
        tokenHash,
        uid,
        expiresAtSec: expSec,
      })
      .onConflictDoUpdate({
        target: revokedTokens.tokenHash,
        set: { expiresAtSec: expSec, revokedAt: new Date() },
      });
  } catch (error) {
    wrapDbError('revokeRawToken', error);
  }
}

export async function revokeUserSessions(uid: string): Promise<void> {
  try {
    const db = getDb();
    const nowSec = Math.floor(Date.now() / 1000);
    await db
      .update(users)
      .set({ revokedAfterSec: nowSec })
      .where(eq(users.uid, uid));
  } catch (error) {
    wrapDbError('revokeUserSessions', error);
  }
}

export async function isUserSessionValid(
  uid: string,
  tokenIssuedAtSec: number,
  rawToken: string
): Promise<
  { valid: true; user: AuthUser } | { valid: false; status: number; error: string }
> {
  if (await isTokenRevoked(rawToken)) {
    return {
      valid: false,
      status: 401,
      error: 'Session has been revoked. Please sign in again.',
    };
  }

  try {
    return await withAutoSchemaInit(async () => {
      const db = getDb();
      const [record] = await db.select().from(users).where(eq(users.uid, uid)).limit(1);
      if (!record) {
        return {
          valid: false as const,
          status: 401,
          error: 'User profile not provisioned yet. Complete sign-in sync first.',
        };
      }

      if (record.status !== 'active') {
        return {
          valid: false as const,
          status: 403,
          error: 'This account has been suspended by a SOC Administrator.',
        };
      }

      if (record.revokedAfterSec > 0 && tokenIssuedAtSec <= record.revokedAfterSec) {
        return {
          valid: false as const,
          status: 401,
          error: 'Session was revoked after sign-out or role suspension. Please sign in again.',
        };
      }

      return { valid: true as const, user: toAuthUser(record) };
    });
  } catch (error) {
    wrapDbError('isUserSessionValid', error);
  }
}

export async function hasAnyAdmin(orgId = DEFAULT_ORG_ID): Promise<boolean> {
  try {
    const db = getDb();
    const [org] = await db
      .select({ bootstrapLocked: organizations.bootstrapLocked })
      .from(organizations)
      .where(eq(organizations.id, orgId))
      .limit(1);

    if (org?.bootstrapLocked) return true;
    if (orgId === DEFAULT_ORG_ID && Boolean(getEnvAdminEmail())) {
      return true;
    }

    const [adminRow] = await db
      .select({ uid: users.uid })
      .from(users)
      .where(and(eq(users.orgId, orgId), eq(users.role, 'soc_admin')))
      .limit(1);

    return Boolean(adminRow);
  } catch (error) {
    wrapDbError('hasAnyAdmin', error);
  }
}

export async function getAuthStatus(
  firebaseProjectId: string,
  orgId = DEFAULT_ORG_ID
): Promise<{
  needsAdminBootstrap: boolean;
  envAdminConfigured: boolean;
  firebaseProjectId: string;
}> {
  await ensureOrganization(orgId, orgId === DEFAULT_ORG_ID ? 'AcmeCorp SOC' : orgId);
  const envAdminConfigured = orgId === DEFAULT_ORG_ID && Boolean(getEnvAdminEmail());
  const adminExists = await hasAnyAdmin(orgId);
  return {
    needsAdminBootstrap: !adminExists,
    envAdminConfigured,
    firebaseProjectId,
  };
}

/**
 * Atomic, transaction-serialized one-time first-run SOC Administrator bootstrap.
 * Uses PostgreSQL row-level locking (`SELECT ... FOR UPDATE`) on the organization row
 * so concurrent bootstrap requests can NEVER both claim admin, and persists
 * `bootstrap_locked = true` durably across restarts.
 */
export async function bootstrapFirstAdminWithFirebase(params: {
  token: VerifiedFirebaseToken;
  fullName?: unknown;
  orgId?: string;
}): Promise<{ ok: true; user: AuthUser } | { ok: false; status: number; error: string }> {
  const orgId = params.orgId || DEFAULT_ORG_ID;

  if (!params.token.emailVerified) {
    await recordAuditEvent({
      orgId,
      actorEmail: params.token.email,
      actorRole: 'anonymous',
      action: 'ADMIN_BOOTSTRAP',
      target: params.token.email,
      outcome: 'DENY',
      details: 'Blocked admin bootstrap attempt from unverified email address.',
    });
    return {
      ok: false,
      status: 403,
      error: 'Verify your email address before claiming the initial SOC Administrator role.',
    };
  }

  const envAdminEmail = getEnvAdminEmail();
  if (orgId === DEFAULT_ORG_ID && envAdminEmail && params.token.email !== envAdminEmail) {
    await recordAuditEvent({
      orgId,
      actorEmail: params.token.email,
      actorRole: 'anonymous',
      action: 'ADMIN_BOOTSTRAP',
      target: params.token.email,
      outcome: 'DENY',
      details:
        'Blocked admin bootstrap attempt because SOC_ADMIN_EMAIL is configured for a different address.',
    });
    return {
      ok: false,
      status: 403,
      error: 'SOC Administrator is restricted to the configured SOC_ADMIN_EMAIL.',
    };
  }

  try {
    return await withAutoSchemaInit<
      { ok: true; user: AuthUser } | { ok: false; status: number; error: string }
    >(async () => {
      const db = getDb();
      await ensureOrganization(orgId, orgId === DEFAULT_ORG_ID ? 'AcmeCorp SOC' : orgId);

      return await db.transaction(async (tx) => {
      // Lock the organization row exclusively for the duration of the bootstrap transaction
      const [lockedOrg] = await tx
        .select()
        .from(organizations)
        .where(eq(organizations.id, orgId))
        .for('update');

      if (!lockedOrg) {
        return { ok: false as const, status: 500, error: 'Organization record unavailable.' };
      }

      const [existingAdmin] = await tx
        .select({ uid: users.uid })
        .from(users)
        .where(and(eq(users.orgId, orgId), eq(users.role, 'soc_admin')))
        .limit(1);

      const [existingCaller] = await tx
        .select()
        .from(users)
        .where(eq(users.uid, params.token.uid))
        .limit(1);

      const allowEnvInitialClaim =
        orgId === DEFAULT_ORG_ID &&
        Boolean(envAdminEmail) &&
        params.token.email === envAdminEmail &&
        !lockedOrg.bootstrapLocked;

      if ((lockedOrg.bootstrapLocked || Boolean(existingAdmin)) && !allowEnvInitialClaim) {
        await tx.insert(auditLogs).values({
          id: crypto.randomUUID(),
          orgId,
          actorEmail: params.token.email,
          actorRole: existingCaller?.role ?? 'anonymous',
          action: 'ADMIN_BOOTSTRAP',
          target: params.token.email,
          outcome: 'DENY',
          details:
            'Blocked duplicate first-run admin bootstrap attempt (bootstrap permanently locked in PostgreSQL).',
        });
        return {
          ok: false as const,
          status: 409,
          error:
            'Initial SOC Administrator has already been claimed. Subsequent registrations receive Tier-1 Analyst access.',
        };
      }

      const now = new Date();
      const fullName = deriveDisplayName(params.token, params.fullName);
      const isEnvManaged = Boolean(
        orgId === DEFAULT_ORG_ID && envAdminEmail && params.token.email === envAdminEmail
      );

      // Atomically claim the bootstrap lock only if still unlocked
      const [claimedOrg] = await tx
        .update(organizations)
        .set({
          bootstrapLocked: true,
          bootstrapClaimedByUid: params.token.uid,
          bootstrapClaimedAt: now,
          updatedAt: now,
        })
        .where(and(eq(organizations.id, orgId), eq(organizations.bootstrapLocked, false)))
        .returning({ id: organizations.id });

      if (!claimedOrg) {
        return {
          ok: false as const,
          status: 409,
          error:
            'Initial SOC Administrator has already been claimed. Subsequent registrations receive Tier-1 Analyst access.',
        };
      }

      const [adminRow] = await tx
        .insert(users)
        .values({
          uid: params.token.uid,
          orgId,
          fullName,
          email: params.token.email,
          emailVerified: true,
          role: 'soc_admin',
          status: 'active',
          revokedAfterSec: 0,
          isEnvManaged,
          createdAt: now,
          lastLoginAt: now,
        })
        .onConflictDoUpdate({
          target: users.uid,
          set: {
            fullName,
            email: params.token.email,
            emailVerified: true,
            role: 'soc_admin',
            status: 'active',
            lastLoginAt: now,
            isEnvManaged,
          },
        })
        .returning();

      await tx.insert(auditLogs).values({
        id: crypto.randomUUID(),
        orgId,
        actorEmail: adminRow.email,
        actorRole: 'soc_admin',
        action: 'ADMIN_BOOTSTRAP',
        target: adminRow.email,
        outcome: 'ALLOW',
        details:
          'Initial SOC Administrator claimed atomically via verified Firebase Auth identity; bootstrap permanently locked.',
      });

      return { ok: true as const, user: toAuthUser(adminRow) };
      });
    });
  } catch (error) {
    wrapDbError('bootstrapFirstAdminWithFirebase', error);
  }
}

/**
 * Syncs an authenticated Firebase user into PostgreSQL.
 * PRINCIPLE OF LEAST PRIVILEGE:
 * - Never trusts any role or orgId sent by the frontend.
 * - Newly registered users ALWAYS receive 'tier1_analyst' (unless matching
 *   server-side SOC_ADMIN_EMAIL env var with verified email).
 */
export async function syncAuthenticatedFirebaseUser(params: {
  token: VerifiedFirebaseToken;
  fullName?: unknown;
  orgId?: string;
}): Promise<
  { ok: true; user: AuthUser; created: boolean } | { ok: false; status: number; error: string }
> {
  const orgId = params.orgId || DEFAULT_ORG_ID;

  try {
    return await withAutoSchemaInit<
      { ok: true; user: AuthUser; created: boolean } | { ok: false; status: number; error: string }
    >(async () => {
    const db = getDb();
    await ensureOrganization(orgId, orgId === DEFAULT_ORG_ID ? 'AcmeCorp SOC' : orgId);
    const now = new Date();
    const envAdminEmail = getEnvAdminEmail();

    const [existing] = await db
      .select()
      .from(users)
      .where(eq(users.uid, params.token.uid))
      .limit(1);

    if (existing) {
      if (existing.status !== 'active') {
        await recordAuditEvent({
          orgId: existing.orgId,
          actorEmail: existing.email,
          actorRole: existing.role,
          action: 'USER_LOGIN',
          target: existing.email,
          outcome: 'DENY',
          details: 'Sign-in rejected because user account is suspended.',
        });
        return {
          ok: false,
          status: 403,
          error: 'This account has been suspended by a SOC Administrator.',
        };
      }

      if (existing.revokedAfterSec > 0 && params.token.iat <= existing.revokedAfterSec) {
        return {
          ok: false,
          status: 401,
          error: 'Session token was revoked after sign-out. Please sign in again.',
        };
      }

      const nextFullName =
        typeof params.fullName === 'string' && params.fullName.trim().length >= 2
          ? params.fullName.trim().slice(0, 80)
          : existing.fullName;

      const enforceEnvAdmin =
        existing.orgId === DEFAULT_ORG_ID &&
        Boolean(envAdminEmail) &&
        params.token.email === envAdminEmail &&
        params.token.emailVerified;

      const nextRole: UserRole = enforceEnvAdmin ? 'soc_admin' : existing.role;
      const nextEnvManaged = enforceEnvAdmin ? true : existing.isEnvManaged;

      const [updated] = await db
        .update(users)
        .set({
          email: params.token.email,
          emailVerified: params.token.emailVerified,
          fullName: nextFullName,
          role: nextRole,
          isEnvManaged: nextEnvManaged,
          lastLoginAt: now,
        })
        .where(eq(users.uid, existing.uid))
        .returning();

      if (enforceEnvAdmin) {
        await db
          .update(organizations)
          .set({ bootstrapLocked: true, updatedAt: now })
          .where(eq(organizations.id, DEFAULT_ORG_ID));
      }

      await recordAuditEvent({
        orgId: updated.orgId,
        actorEmail: updated.email,
        actorRole: updated.role,
        action: 'USER_LOGIN',
        target: updated.email,
        outcome: 'ALLOW',
        details: `Authenticated via Firebase (${params.token.signInProvider || 'firebase'}) with ${updated.role} role.`,
      });

      return { ok: true, user: toAuthUser(updated), created: false };
    }

    const isEnvAdmin =
      orgId === DEFAULT_ORG_ID &&
      Boolean(envAdminEmail) &&
      params.token.email === envAdminEmail &&
      params.token.emailVerified;

    const assignedRole: UserRole = isEnvAdmin ? 'soc_admin' : 'tier1_analyst';

    // Concurrent-safe upsert with onConflictDoNothing + fallback select
    const inserted = await db
      .insert(users)
      .values({
        uid: params.token.uid,
        orgId,
        fullName: deriveDisplayName(params.token, params.fullName),
        email: params.token.email,
        emailVerified: params.token.emailVerified,
        role: assignedRole,
        status: 'active',
        revokedAfterSec: 0,
        isEnvManaged: isEnvAdmin,
        createdAt: now,
        lastLoginAt: now,
      })
      .onConflictDoNothing({ target: users.uid })
      .returning();

    let createdRow = inserted[0];
    let wasCreated = true;

    if (!createdRow) {
      wasCreated = false;
      const [concurrentRow] = await db
        .select()
        .from(users)
        .where(eq(users.uid, params.token.uid))
        .limit(1);
      if (!concurrentRow) {
        return { ok: false, status: 500, error: 'Failed to synchronize user profile.' };
      }
      createdRow = concurrentRow;
    }

    if (isEnvAdmin) {
      await db
        .update(organizations)
        .set({
          bootstrapLocked: true,
          bootstrapClaimedByUid: createdRow.uid,
          bootstrapClaimedAt: now,
          updatedAt: now,
        })
        .where(eq(organizations.id, DEFAULT_ORG_ID));
    }

    await recordAuditEvent({
      orgId: createdRow.orgId,
      actorEmail: createdRow.email,
      actorRole: createdRow.role,
      action: wasCreated ? 'USER_SIGNUP' : 'USER_LOGIN',
      target: createdRow.email,
      outcome: 'ALLOW',
      details: isEnvAdmin
        ? 'Provisioned environment-configured SOC Administrator via Firebase Auth.'
        : 'Self-registered Firebase user provisioned with default least-privilege Tier-1 Analyst role.',
    });

    return { ok: true, user: toAuthUser(createdRow), created: wasCreated };
    });
  } catch (error) {
    wrapDbError('syncAuthenticatedFirebaseUser', error);
  }
}

export async function getUserByUid(uid: string): Promise<AuthUser | null> {
  try {
    const db = getDb();
    const [record] = await db.select().from(users).where(eq(users.uid, uid)).limit(1);
    return record ? toAuthUser(record) : null;
  } catch (error) {
    wrapDbError('getUserByUid', error);
  }
}

export async function listUsersForOrg(orgId: string): Promise<AdminUserRecord[]> {
  try {
    const db = getDb();
    const rows = await db
      .select()
      .from(users)
      .where(eq(users.orgId, orgId))
      .orderBy(users.createdAt);
    return rows.map(toAdminUserRecord);
  } catch (error) {
    wrapDbError('listUsersForOrg', error);
  }
}

export async function updateUserRole(params: {
  actor: AuthUser;
  targetUid: string;
  newRole: unknown;
}): Promise<{ ok: true; user: AdminUserRecord } | { ok: false; status: number; error: string }> {
  if (typeof params.newRole !== 'string' || !VALID_ROLES.has(params.newRole as UserRole)) {
    return { ok: false, status: 400, error: 'Invalid target role.' };
  }

  try {
    const db = getDb();
    return await db.transaction(async (tx) => {
      const [target] = await tx
        .select()
        .from(users)
        .where(eq(users.uid, params.targetUid))
        .for('update');

      if (!target) {
        return { ok: false as const, status: 404, error: 'User account not found.' };
      }

      if (target.orgId !== params.actor.orgId) {
        await tx.insert(auditLogs).values({
          id: crypto.randomUUID(),
          orgId: params.actor.orgId,
          actorEmail: params.actor.email,
          actorRole: params.actor.role,
          action: 'CROSS_ORG_ROLE_CHANGE',
          target: target.email,
          outcome: 'DENY',
          details: `Blocked cross-organization role modification targeting user in ${target.orgId}.`,
        });
        return {
          ok: false as const,
          status: 403,
          error: 'Cross-organization access denied.',
        };
      }

      const nextRole = params.newRole as UserRole;
      if (target.isEnvManaged && nextRole !== 'soc_admin') {
        return {
          ok: false as const,
          status: 400,
          error: 'The environment-configured SOC Admin account cannot be demoted.',
        };
      }

      if (target.role === 'soc_admin' && nextRole !== 'soc_admin') {
        const activeAdmins = await tx
          .select({ uid: users.uid })
          .from(users)
          .where(
            and(
              eq(users.orgId, target.orgId),
              eq(users.role, 'soc_admin'),
              eq(users.status, 'active')
            )
          );
        if (activeAdmins.length <= 1) {
          return {
            ok: false as const,
            status: 400,
            error: 'Cannot demote the last active SOC Administrator in this organization.',
          };
        }
      }

      const previousRole = target.role;
      const [updated] = await tx
        .update(users)
        .set({ role: nextRole })
        .where(eq(users.uid, target.uid))
        .returning();

      await tx.insert(auditLogs).values({
        id: crypto.randomUUID(),
        orgId: params.actor.orgId,
        actorEmail: params.actor.email,
        actorRole: params.actor.role,
        action: 'ROLE_UPDATED',
        target: target.email,
        outcome: 'ALLOW',
        details: `Changed role from ${previousRole} to ${nextRole}.`,
      });

      return { ok: true as const, user: toAdminUserRecord(updated) };
    });
  } catch (error) {
    wrapDbError('updateUserRole', error);
  }
}

export async function updateUserStatus(params: {
  actor: AuthUser;
  targetUid: string;
  newStatus: unknown;
}): Promise<{ ok: true; user: AdminUserRecord } | { ok: false; status: number; error: string }> {
  if (params.newStatus !== 'active' && params.newStatus !== 'suspended') {
    return { ok: false, status: 400, error: 'Status must be "active" or "suspended".' };
  }
  const nextStatus: 'active' | 'suspended' = params.newStatus;

  try {
    const db = getDb();
    return await db.transaction(async (tx) => {
      const [target] = await tx
        .select()
        .from(users)
        .where(eq(users.uid, params.targetUid))
        .for('update');

      if (!target) {
        return { ok: false as const, status: 404, error: 'User account not found.' };
      }

      if (target.orgId !== params.actor.orgId) {
        await tx.insert(auditLogs).values({
          id: crypto.randomUUID(),
          orgId: params.actor.orgId,
          actorEmail: params.actor.email,
          actorRole: params.actor.role,
          action: 'CROSS_ORG_STATUS_CHANGE',
          target: target.email,
          outcome: 'DENY',
          details: `Blocked cross-organization status modification targeting user in ${target.orgId}.`,
        });
        return {
          ok: false as const,
          status: 403,
          error: 'Cross-organization access denied.',
        };
      }

      if (target.uid === params.actor.uid && nextStatus === 'suspended') {
        return {
          ok: false as const,
          status: 400,
          error: 'You cannot suspend your own active admin account.',
        };
      }

      if (target.isEnvManaged && nextStatus === 'suspended') {
        return {
          ok: false as const,
          status: 400,
          error: 'The environment-configured SOC Admin account cannot be suspended.',
        };
      }

      if (target.role === 'soc_admin' && nextStatus === 'suspended') {
        const activeAdmins = await tx
          .select({ uid: users.uid })
          .from(users)
          .where(
            and(
              eq(users.orgId, target.orgId),
              eq(users.role, 'soc_admin'),
              eq(users.status, 'active')
            )
          );
        if (activeAdmins.length <= 1) {
          return {
            ok: false as const,
            status: 400,
            error: 'Cannot suspend the last active SOC Administrator.',
          };
        }
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const [updated] = await tx
        .update(users)
        .set({
          status: nextStatus,
          ...(nextStatus === 'suspended' ? { revokedAfterSec: nowSec } : {}),
        })
        .where(eq(users.uid, target.uid))
        .returning();

      await tx.insert(auditLogs).values({
        id: crypto.randomUUID(),
        orgId: params.actor.orgId,
        actorEmail: params.actor.email,
        actorRole: params.actor.role,
        action: nextStatus === 'suspended' ? 'USER_SUSPENDED' : 'USER_REACTIVATED',
        target: target.email,
        outcome: 'ALLOW',
        details: `Account status set to ${nextStatus}${nextStatus === 'suspended' ? ' and active sessions revoked' : ''}.`,
      });

      return { ok: true as const, user: toAdminUserRecord(updated) };
    });
  } catch (error) {
    wrapDbError('updateUserStatus', error);
  }
}

export async function getOrgContextForOrg(orgId: string): Promise<OrganizationContext> {
  const org = await ensureOrganization(orgId, orgId === DEFAULT_ORG_ID ? 'AcmeCorp SOC' : orgId);
  return toOrgContext(org);
}

export async function setOrgContextForOrg(
  orgId: string,
  next: OrganizationContext,
  actor: AuthUser
): Promise<OrganizationContext> {
  try {
    return await withAutoSchemaInit<OrganizationContext>(async () => {
      const db = getDb();
      await ensureOrganization(orgId, orgId === DEFAULT_ORG_ID ? 'AcmeCorp SOC' : orgId);
    const [updated] = await db
      .update(organizations)
      .set({
        companyDomain: next.companyDomain,
        targetDepartment: next.targetDepartment,
        vipExecutives: next.vipExecutives.map((v) => ({ ...v })),
        updatedAt: new Date(),
      })
      .where(eq(organizations.id, orgId))
      .returning();

    await recordAuditEvent({
      orgId,
      actorEmail: actor.email,
      actorRole: actor.role,
      action: 'ORG_CONTEXT_UPDATED',
      target: updated.companyDomain,
      outcome: 'ALLOW',
      details: `Updated org domain (${updated.companyDomain}) and ${updated.vipExecutives.length} VIP executives.`,
    });

      return toOrgContext(updated);
    });
  } catch (error) {
    wrapDbError('setOrgContextForOrg', error);
  }
}

// --- Case-Level & Organization-Level Isolated Persistent SOC Case Store ---

export async function saveSocCase(params: {
  actor: AuthUser;
  headers: string;
  body: string;
  fileName?: string;
  report: TriageReport;
}): Promise<SocCaseRecord> {
  try {
    const db = getDb();
    const now = new Date();
    const label = params.report.subjectSummary || params.fileName || 'Reported Email Triage';

    const [inserted] = await db
      .insert(socCases)
      .values({
        id: params.report.id,
        orgId: params.actor.orgId,
        ownerUid: params.actor.uid,
        ownerEmail: params.actor.email,
        label,
        headers: params.headers,
        body: params.body,
        fileName: params.fileName ?? null,
        report: params.report,
        createdAt: now,
        updatedAt: now,
      })
      .returning();

    return toSocCaseRecord(inserted, []);
  } catch (error) {
    wrapDbError('saveSocCase', error);
  }
}

export async function listCasesForUser(user: AuthUser): Promise<SocCaseRecord[]> {
  try {
    const db = getDb();
    const canReadOrgCases = roleHasPermission(user.role, 'cases:read_org');

    const rows = await db
      .select()
      .from(socCases)
      .where(
        canReadOrgCases
          ? eq(socCases.orgId, user.orgId)
          : and(eq(socCases.orgId, user.orgId), eq(socCases.ownerUid, user.uid))
      )
      .orderBy(desc(socCases.createdAt))
      .limit(50);

    if (rows.length === 0) return [];

    const caseIds = rows.map((r) => r.id);
    const noteRows = await db
      .select()
      .from(analystNotes)
      .where(inArray(analystNotes.caseId, caseIds))
      .orderBy(analystNotes.createdAt);

    const notesByCase = new Map<string, AnalystNote[]>();
    for (const nr of noteRows) {
      const list = notesByCase.get(nr.caseId) ?? [];
      list.push(toAnalystNote(nr));
      notesByCase.set(nr.caseId, list);
    }

    return rows.map((row) => ({
      ...toSocCaseRecord(row, notesByCase.get(row.id) ?? []),
      report: filterReportForRole(row.report, user.role),
    }));
  } catch (error) {
    wrapDbError('listCasesForUser', error);
  }
}

export async function getCaseForUser(
  caseId: string,
  user: AuthUser
): Promise<{ ok: true; record: SocCaseRecord } | { ok: false; status: number; error: string }> {
  try {
    const db = getDb();
    const [row] = await db.select().from(socCases).where(eq(socCases.id, caseId)).limit(1);

    if (!row) {
      return { ok: false, status: 404, error: 'SOC case not found.' };
    }

    if (row.orgId !== user.orgId) {
      await recordAuditEvent({
        orgId: user.orgId,
        actorEmail: user.email,
        actorRole: user.role,
        action: 'CROSS_ORG_CASE_ACCESS',
        target: caseId,
        outcome: 'DENY',
        details: `Blocked cross-organization case access targeting org ${row.orgId}.`,
      });
      return { ok: false, status: 403, error: 'Cross-organization case access denied.' };
    }

    const canReadOrgCases = roleHasPermission(user.role, 'cases:read_org');
    if (!canReadOrgCases && row.ownerUid !== user.uid) {
      await recordAuditEvent({
        orgId: user.orgId,
        actorEmail: user.email,
        actorRole: user.role,
        action: 'CASE_ACCESS_DENIED',
        target: caseId,
        outcome: 'DENY',
        details: 'Tier-1 Analyst blocked from reading another analyst case.',
      });
      return {
        ok: false,
        status: 403,
        error: 'Case-level isolation: you can only access cases assigned to your account.',
      };
    }

    const noteRows = await db
      .select()
      .from(analystNotes)
      .where(eq(analystNotes.caseId, row.id))
      .orderBy(analystNotes.createdAt);

    return {
      ok: true,
      record: {
        ...toSocCaseRecord(row, noteRows.map(toAnalystNote)),
        report: filterReportForRole(row.report, user.role),
      },
    };
  } catch (error) {
    wrapDbError('getCaseForUser', error);
  }
}

export async function addAnalystNoteToCase(params: {
  caseId: string;
  actor: AuthUser;
  content: unknown;
}): Promise<{ ok: true; note: AnalystNote } | { ok: false; status: number; error: string }> {
  const access = await getCaseForUser(params.caseId, params.actor);
  if (!access.ok) return access;

  const text = typeof params.content === 'string' ? params.content.trim().slice(0, 2000) : '';
  if (!text) {
    return { ok: false, status: 400, error: 'Analyst note cannot be empty.' };
  }

  try {
    const db = getDb();
    const now = new Date();
    const [inserted] = await db
      .insert(analystNotes)
      .values({
        id: crypto.randomUUID(),
        caseId: params.caseId,
        orgId: params.actor.orgId,
        authorUid: params.actor.uid,
        authorEmail: params.actor.email,
        authorRole: params.actor.role,
        content: text,
        createdAt: now,
      })
      .returning();

    await db
      .update(socCases)
      .set({ updatedAt: now })
      .where(eq(socCases.id, params.caseId));

    await recordAuditEvent({
      orgId: params.actor.orgId,
      actorEmail: params.actor.email,
      actorRole: params.actor.role,
      action: 'CASE_NOTE_ADDED',
      target: params.caseId,
      outcome: 'ALLOW',
      details: `Added analyst note to case ${params.caseId.slice(0, 8)}.`,
    });

    return { ok: true, note: toAnalystNote(inserted) };
  } catch (error) {
    wrapDbError('addAnalystNoteToCase', error);
  }
}

/**
 * Updates case lifecycle status, assignee, or analyst verdict with strict
 * org_id isolation, role enforcement, lifecycle state-machine validation,
 * and mandatory PostgreSQL audit logging on every change.
 */
export async function updateSocCaseWorkflow(params: {
  caseId: string;
  actor: AuthUser;
  status?: unknown;
  assignedToUid?: unknown;
  verdict?: unknown;
  verdictReason?: unknown;
}): Promise<
  { ok: true; record: SocCaseRecord } | { ok: false; status: number; error: string }
> {
  const hasStatus = params.status !== undefined;
  const hasAssignee = params.assignedToUid !== undefined;
  const hasVerdict = params.verdict !== undefined;

  if (!hasStatus && !hasAssignee && !hasVerdict) {
    return {
      ok: false,
      status: 400,
      error: 'Provide at least one workflow update: status, assignedToUid, or verdict.',
    };
  }

  let nextStatus: CaseStatus | undefined;
  if (hasStatus) {
    if (typeof params.status !== 'string' || !VALID_CASE_STATUSES.has(params.status as CaseStatus)) {
      return {
        ok: false,
        status: 400,
        error: 'Invalid case status. Expected NEW, IN_PROGRESS, ESCALATED, RESOLVED, or CLOSED.',
      };
    }
    nextStatus = params.status as CaseStatus;
  }

  let nextVerdict: VerdictType | undefined;
  if (hasVerdict) {
    if (
      typeof params.verdict !== 'string' ||
      !VALID_VERDICTS.has(params.verdict as VerdictType)
    ) {
      return {
        ok: false,
        status: 400,
        error: 'Invalid verdict. Expected MALICIOUS, SUSPICIOUS_BEC, BENIGN, or INCONCLUSIVE.',
      };
    }
    nextVerdict = params.verdict as VerdictType;
  }

  const canManageOrgCases = roleHasPermission(params.actor.role, 'cases:read_org');

  try {
    const db = getDb();
    return await db.transaction(async (tx) => {
      const [row] = await tx
        .select()
        .from(socCases)
        .where(eq(socCases.id, params.caseId))
        .for('update');

      if (!row) {
        return { ok: false as const, status: 404, error: 'SOC case not found.' };
      }

      if (row.orgId !== params.actor.orgId) {
        await tx.insert(auditLogs).values({
          id: crypto.randomUUID(),
          orgId: params.actor.orgId,
          actorEmail: params.actor.email,
          actorRole: params.actor.role,
          action: 'CROSS_ORG_CASE_ACCESS',
          target: params.caseId,
          outcome: 'DENY',
          details: `Blocked cross-organization workflow update targeting org ${row.orgId}.`,
        });
        return { ok: false as const, status: 403, error: 'Cross-organization case access denied.' };
      }

      if (!canManageOrgCases && row.ownerUid !== params.actor.uid) {
        await tx.insert(auditLogs).values({
          id: crypto.randomUUID(),
          orgId: params.actor.orgId,
          actorEmail: params.actor.email,
          actorRole: params.actor.role,
          action: 'CASE_WORKFLOW_DENIED',
          target: params.caseId,
          outcome: 'DENY',
          details: 'Tier-1 Analyst blocked from modifying another analyst case.',
        });
        return {
          ok: false as const,
          status: 403,
          error: 'Case-level isolation: you can only modify your own assigned cases.',
        };
      }

      // Least-privilege restrictions for Tier-1 Analysts
      if (!canManageOrgCases) {
        if (hasAssignee) {
          return {
            ok: false as const,
            status: 403,
            error: 'Tier-2 Responder or SOC Administrator role is required to reassign cases.',
          };
        }
        if (hasVerdict) {
          return {
            ok: false as const,
            status: 403,
            error: 'Tier-2 Responder or SOC Administrator role is required to override case verdicts.',
          };
        }
        if (nextStatus && nextStatus !== 'IN_PROGRESS' && nextStatus !== 'ESCALATED') {
          return {
            ok: false as const,
            status: 403,
            error:
              'Tier-1 Analysts can transition cases to IN_PROGRESS or ESCALATED; Tier-2+ clearance is required to resolve or close cases.',
          };
        }
      }

      const currentStatus: CaseStatus = row.caseStatus ?? 'NEW';
      const now = new Date();
      const auditEvents: Array<{ action: string; details: string }> = [];

      let resolvedStatus: CaseStatus = currentStatus;
      if (nextStatus && nextStatus !== currentStatus) {
        const allowedTargets = VALID_CASE_TRANSITIONS[currentStatus] ?? [];
        if (!allowedTargets.includes(nextStatus)) {
          return {
            ok: false as const,
            status: 400,
            error: `Invalid case lifecycle transition from ${currentStatus} to ${nextStatus}. Allowed next states: ${allowedTargets.length > 0 ? allowedTargets.join(', ') : 'none (CLOSED is terminal)'}.`,
          };
        }
        resolvedStatus = nextStatus;
        auditEvents.push({
          action: 'CASE_STATUS_UPDATED',
          details: `Transitioned case lifecycle status from ${currentStatus} to ${nextStatus}.`,
        });
      }

      let resolvedAssignedUid = row.assignedToUid ?? null;
      let resolvedAssignedEmail = row.assignedToEmail ?? null;
      if (hasAssignee) {
        if (params.assignedToUid === null || params.assignedToUid === '') {
          resolvedAssignedUid = null;
          resolvedAssignedEmail = null;
          auditEvents.push({
            action: 'CASE_ASSIGNED',
            details: `Cleared case assignment (previously ${row.assignedToEmail ?? 'unassigned'}).`,
          });
        } else if (typeof params.assignedToUid === 'string') {
          const [assignee] = await tx
            .select()
            .from(users)
            .where(eq(users.uid, params.assignedToUid))
            .limit(1);

          if (!assignee) {
            return { ok: false as const, status: 404, error: 'Target assignee user not found.' };
          }
          if (assignee.orgId !== params.actor.orgId) {
            await tx.insert(auditLogs).values({
              id: crypto.randomUUID(),
              orgId: params.actor.orgId,
              actorEmail: params.actor.email,
              actorRole: params.actor.role,
              action: 'CROSS_ORG_CASE_ASSIGNMENT',
              target: params.caseId,
              outcome: 'DENY',
              details: `Blocked cross-organization case assignment to user in ${assignee.orgId}.`,
            });
            return {
              ok: false as const,
              status: 403,
              error: 'Cannot assign a case to a user outside your organization.',
            };
          }
          if (assignee.status !== 'active') {
            return {
              ok: false as const,
              status: 400,
              error: 'Cannot assign a case to a suspended user account.',
            };
          }
          resolvedAssignedUid = assignee.uid;
          resolvedAssignedEmail = assignee.email;
          auditEvents.push({
            action: 'CASE_ASSIGNED',
            details: `Assigned case to ${assignee.email} (${assignee.role}).`,
          });
        } else {
          return { ok: false as const, status: 400, error: 'assignedToUid must be a string or null.' };
        }
      }

      let resolvedReport: TriageReport = row.report;
      if (nextVerdict && nextVerdict !== row.report.verdict) {
        const previousVerdict = row.report.verdict;
        const reasonNote =
          typeof params.verdictReason === 'string' && params.verdictReason.trim()
            ? ` Reason: ${params.verdictReason.trim().slice(0, 300)}`
            : '';
        resolvedReport = {
          ...row.report,
          verdict: nextVerdict,
        };
        auditEvents.push({
          action: 'CASE_VERDICT_UPDATED',
          details: `Analyst override changed verdict from ${previousVerdict} to ${nextVerdict}.${reasonNote}`,
        });
      }

      const [updated] = await tx
        .update(socCases)
        .set({
          caseStatus: resolvedStatus,
          assignedToUid: resolvedAssignedUid,
          assignedToEmail: resolvedAssignedEmail,
          report: resolvedReport,
          updatedAt: now,
        })
        .where(eq(socCases.id, row.id))
        .returning();

      for (const evt of auditEvents) {
        await tx.insert(auditLogs).values({
          id: crypto.randomUUID(),
          orgId: params.actor.orgId,
          actorEmail: params.actor.email,
          actorRole: params.actor.role,
          action: evt.action,
          target: row.id,
          outcome: 'ALLOW',
          details: evt.details,
        });
      }

      const noteRows = await tx
        .select()
        .from(analystNotes)
        .where(eq(analystNotes.caseId, row.id))
        .orderBy(analystNotes.createdAt);

      return {
        ok: true as const,
        record: {
          ...toSocCaseRecord(updated, noteRows.map(toAnalystNote)),
          report: filterReportForRole(updated.report, params.actor.role),
        },
      };
    });
  } catch (error) {
    wrapDbError('updateSocCaseWorkflow', error);
  }
}

export async function deleteCaseForUser(
  caseId: string,
  user: AuthUser
): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  try {
    const db = getDb();
    const [record] = await db.select().from(socCases).where(eq(socCases.id, caseId)).limit(1);
    if (!record) {
      return { ok: false, status: 404, error: 'SOC case not found.' };
    }

    if (record.orgId !== user.orgId) {
      await recordAuditEvent({
        orgId: user.orgId,
        actorEmail: user.email,
        actorRole: user.role,
        action: 'CROSS_ORG_CASE_DELETE',
        target: caseId,
        outcome: 'DENY',
        details: `Blocked cross-organization case deletion targeting org ${record.orgId}.`,
      });
      return { ok: false, status: 403, error: 'Cross-organization case access denied.' };
    }

    if (record.ownerUid !== user.uid && user.role !== 'soc_admin') {
      return {
        ok: false,
        status: 403,
        error: 'Only the case owner or a SOC Administrator can delete this case.',
      };
    }

    await db.delete(socCases).where(eq(socCases.id, caseId));

    await recordAuditEvent({
      orgId: user.orgId,
      actorEmail: user.email,
      actorRole: user.role,
      action: 'CASE_DELETED',
      target: caseId,
      outcome: 'ALLOW',
      details: `Deleted SOC case ${caseId.slice(0, 8)}.`,
    });

    return { ok: true };
  } catch (error) {
    wrapDbError('deleteCaseForUser', error);
  }
}

export function roleHasPermission(role: UserRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role].includes(permission);
}

/**
 * Server-side Principle of Least Privilege response filter.
 * Strips raw SIEM hunt queries and containment/simulation templates for roles
 * that do not hold `siem:view` / `containment:commands` before leaving the server.
 */
export function filterReportForRole(report: TriageReport, role: UserRole): TriageReport {
  const canViewSiem = roleHasPermission(role, 'siem:view');
  const canViewCommands = roleHasPermission(role, 'containment:commands');

  if (canViewSiem && canViewCommands) {
    return report;
  }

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
            '// Restricted by Principle of Least Privilege: Tier-2 Responder or SOC Admin clearance required to access raw SIEM hunt queries.',
          sentinelKql:
            '// Restricted by Principle of Least Privilege: Tier-2 Responder or SOC Admin clearance required to access raw SIEM hunt queries.',
          wazuhOpenSearch:
            '// Restricted by Principle of Least Privilege: Tier-2 Responder or SOC Admin clearance required to access raw SIEM hunt queries.',
        },
  };
}

/**
 * Cleans up ONLY explicitly scoped test organizations and their child rows
 * without ever touching production organizations or user records.
 */
export async function cleanupTestOrganizations(orgIds: string[], uids: string[] = []): Promise<void> {
  if (orgIds.length === 0 && uids.length === 0) return;
  for (const id of orgIds) {
    if (!id.startsWith('org-test-')) {
      throw new Error(`Refusing to clean up non-test organization "${id}".`);
    }
  }
  const db = getDb();
  if (uids.length > 0) {
    await db.delete(revokedTokens).where(inArray(revokedTokens.uid, uids));
  }
  if (orgIds.length > 0) {
    await db.delete(analystNotes).where(inArray(analystNotes.orgId, orgIds));
    await db.delete(socCases).where(inArray(socCases.orgId, orgIds));
    await db.delete(auditLogs).where(inArray(auditLogs.orgId, orgIds));
    await db.delete(users).where(inArray(users.orgId, orgIds));
    await db.delete(organizations).where(inArray(organizations.id, orgIds));
  }
}
