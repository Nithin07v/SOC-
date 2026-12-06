import crypto from 'node:crypto';
import type {
  AdminUserRecord,
  AnalystNote,
  AuditLogEntry,
  AuthUser,
  Permission,
  UserRole,
} from '../src/types/auth.ts';
import { ROLE_PERMISSIONS } from '../src/types/auth.ts';
import type { OrganizationContext, TriageReport } from '../src/types/triage.ts';
import { DEFAULT_ORGANIZATION_CONTEXT } from '../src/data/sampleEmails.ts';
import type { VerifiedFirebaseToken } from './firebaseAdmin.ts';

export const DEFAULT_ORG_ID = 'org-acmecorp';

interface StoredUser {
  id: string;
  uid: string;
  orgId: string;
  fullName: string;
  email: string;
  emailVerified: boolean;
  role: UserRole;
  status: 'active' | 'suspended';
  createdAt: string;
  lastLoginAt?: string;
  revokedAfterSec: number;
  isEnvManaged?: boolean;
}

interface OrganizationRecord {
  id: string;
  name: string;
  context: OrganizationContext;
  bootstrapLocked: boolean;
}

export interface SocCaseRecord {
  id: string;
  orgId: string;
  ownerUid: string;
  ownerEmail: string;
  label: string;
  headers: string;
  body: string;
  fileName?: string;
  report: TriageReport;
  analystNotes: AnalystNote[];
  createdAt: string;
  updatedAt: string;
}

const MAX_AUDIT_ENTRIES = 250;
const MAX_CASES_PER_ORG = 200;
const VALID_ROLES = new Set<UserRole>(['tier1_analyst', 'tier2_responder', 'soc_admin']);

const organizations = new Map<string, OrganizationRecord>();
const usersByUid = new Map<string, StoredUser>();
const casesById = new Map<string, SocCaseRecord>();
const auditLog: AuditLogEntry[] = [];

// Server-side revocation ledger: tokenHash -> expSec (rejects replayed ID tokens immediately on logout)
const revokedTokenHashes = new Map<string, number>();

function seedDefaultOrg(): void {
  if (!organizations.has(DEFAULT_ORG_ID)) {
    organizations.set(DEFAULT_ORG_ID, {
      id: DEFAULT_ORG_ID,
      name: 'AcmeCorp SOC',
      context: {
        ...DEFAULT_ORGANIZATION_CONTEXT,
        vipExecutives: DEFAULT_ORGANIZATION_CONTEXT.vipExecutives.map((v) => ({ ...v })),
      },
      bootstrapLocked: false,
    });
  }
}

seedDefaultOrg();

function getEnvAdminEmail(): string {
  return (process.env.SOC_ADMIN_EMAIL ?? '').trim().toLowerCase();
}

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

function pruneRevokedTokens(nowSec = Math.floor(Date.now() / 1000)): void {
  for (const [hash, exp] of revokedTokenHashes.entries()) {
    if (exp <= nowSec) {
      revokedTokenHashes.delete(hash);
    }
  }
}

export function isTokenRevoked(rawToken: string): boolean {
  pruneRevokedTokens();
  return revokedTokenHashes.has(hashToken(rawToken));
}

export function revokeRawToken(rawToken: string, expSec: number): void {
  pruneRevokedTokens();
  revokedTokenHashes.set(hashToken(rawToken), expSec);
}

export function revokeUserSessions(uid: string): void {
  const user = usersByUid.get(uid);
  if (user) {
    // Reject any token issued at or before this second
    user.revokedAfterSec = Math.floor(Date.now() / 1000);
  }
}

export function isUserSessionValid(
  uid: string,
  tokenIssuedAtSec: number,
  rawToken: string
): { valid: true; user: AuthUser } | { valid: false; status: number; error: string } {
  if (isTokenRevoked(rawToken)) {
    return {
      valid: false,
      status: 401,
      error: 'Session has been revoked. Please sign in again.',
    };
  }

  const record = usersByUid.get(uid);
  if (!record) {
    return {
      valid: false,
      status: 401,
      error: 'User profile not provisioned yet. Complete sign-in sync first.',
    };
  }

  if (record.status !== 'active') {
    return {
      valid: false,
      status: 403,
      error: 'This account has been suspended by a SOC Administrator.',
    };
  }

  if (record.revokedAfterSec > 0 && tokenIssuedAtSec <= record.revokedAfterSec) {
    return {
      valid: false,
      status: 401,
      error: 'Session was revoked after sign-out or role suspension. Please sign in again.',
    };
  }

  return { valid: true, user: toAuthUser(record) };
}

export function recordAuditEvent(entry: Omit<AuditLogEntry, 'id' | 'timestamp'>): void {
  auditLog.unshift({
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry,
  });
  if (auditLog.length > MAX_AUDIT_ENTRIES) {
    auditLog.length = MAX_AUDIT_ENTRIES;
  }
}

export function getAuditLogForOrg(orgId: string): AuditLogEntry[] {
  return auditLog.filter((entry) => entry.orgId === orgId).slice(0, MAX_AUDIT_ENTRIES);
}

function toAuthUser(record: StoredUser): AuthUser {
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
    createdAt: record.createdAt,
    lastLoginAt: record.lastLoginAt,
  };
}

function toAdminUserRecord(record: StoredUser): AdminUserRecord {
  return {
    id: record.uid,
    uid: record.uid,
    orgId: record.orgId,
    fullName: record.fullName,
    email: record.email,
    emailVerified: record.emailVerified,
    role: record.role,
    status: record.status,
    createdAt: record.createdAt,
    lastLoginAt: record.lastLoginAt,
    isEnvManaged: record.isEnvManaged,
  };
}

export function ensureOrganization(
  orgId: string,
  name: string,
  context?: OrganizationContext
): OrganizationRecord {
  const existing = organizations.get(orgId);
  if (existing) return existing;
  const created: OrganizationRecord = {
    id: orgId,
    name,
    context: context
      ? {
          companyDomain: context.companyDomain,
          targetDepartment: context.targetDepartment,
          vipExecutives: context.vipExecutives.map((v) => ({ ...v })),
        }
      : {
          ...DEFAULT_ORGANIZATION_CONTEXT,
          vipExecutives: DEFAULT_ORGANIZATION_CONTEXT.vipExecutives.map((v) => ({ ...v })),
        },
    bootstrapLocked: false,
  };
  organizations.set(orgId, created);
  return created;
}

export function hasAnyAdmin(orgId = DEFAULT_ORG_ID): boolean {
  const org = organizations.get(orgId);
  if (org?.bootstrapLocked) return true;
  if (orgId === DEFAULT_ORG_ID && Boolean(getEnvAdminEmail())) {
    return true;
  }
  for (const user of usersByUid.values()) {
    if (user.orgId === orgId && user.role === 'soc_admin') {
      return true;
    }
  }
  return false;
}

export function getAuthStatus(firebaseProjectId: string): {
  needsAdminBootstrap: boolean;
  envAdminConfigured: boolean;
  firebaseProjectId: string;
} {
  seedDefaultOrg();
  const envAdminConfigured = Boolean(getEnvAdminEmail());
  return {
    needsAdminBootstrap: !hasAnyAdmin(DEFAULT_ORG_ID),
    envAdminConfigured,
    firebaseProjectId,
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
 * One-time atomic first-run SOC Administrator bootstrap.
 * Requires a verified Firebase ID token with emailVerified === true.
 * Permanently locks bootstrap once the first administrator is claimed.
 */
export function bootstrapFirstAdminWithFirebase(params: {
  token: VerifiedFirebaseToken;
  fullName?: unknown;
  orgId?: string;
}): { ok: true; user: AuthUser } | { ok: false; status: number; error: string } {
  const orgId = params.orgId || DEFAULT_ORG_ID;
  const org = ensureOrganization(orgId, orgId === DEFAULT_ORG_ID ? 'AcmeCorp SOC' : orgId);

  if (!params.token.emailVerified) {
    recordAuditEvent({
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
    recordAuditEvent({
      orgId,
      actorEmail: params.token.email,
      actorRole: 'anonymous',
      action: 'ADMIN_BOOTSTRAP',
      target: params.token.email,
      outcome: 'DENY',
      details: 'Blocked admin bootstrap attempt because SOC_ADMIN_EMAIL is configured for a different address.',
    });
    return {
      ok: false,
      status: 403,
      error: 'SOC Administrator is restricted to the configured SOC_ADMIN_EMAIL.',
    };
  }

  if (org.bootstrapLocked || hasAnyAdmin(orgId)) {
    // Allow env-configured admin on first sign-in even when envAdminConfigured caused hasAnyAdmin to be true
    const allowEnvInitialClaim =
      orgId === DEFAULT_ORG_ID &&
      Boolean(envAdminEmail) &&
      params.token.email === envAdminEmail &&
      !org.bootstrapLocked;

    if (!allowEnvInitialClaim) {
      recordAuditEvent({
        orgId,
        actorEmail: params.token.email,
        actorRole: usersByUid.get(params.token.uid)?.role ?? 'anonymous',
        action: 'ADMIN_BOOTSTRAP',
        target: params.token.email,
        outcome: 'DENY',
        details: 'Blocked duplicate first-run admin bootstrap attempt (bootstrap permanently locked).',
      });
      return {
        ok: false,
        status: 409,
        error:
          'Initial SOC Administrator has already been claimed. Subsequent registrations receive Tier-1 Analyst access.',
      };
    }
  }

  const now = new Date().toISOString();
  const fullName = deriveDisplayName(params.token, params.fullName);
  const existing = usersByUid.get(params.token.uid);

  const adminRecord: StoredUser = existing
    ? {
        ...existing,
        fullName,
        email: params.token.email,
        emailVerified: true,
        role: 'soc_admin',
        status: 'active',
        lastLoginAt: now,
        isEnvManaged: Boolean(envAdminEmail && params.token.email === envAdminEmail),
      }
    : {
        id: params.token.uid,
        uid: params.token.uid,
        orgId,
        fullName,
        email: params.token.email,
        emailVerified: true,
        role: 'soc_admin',
        status: 'active',
        createdAt: now,
        lastLoginAt: now,
        revokedAfterSec: 0,
        isEnvManaged: Boolean(envAdminEmail && params.token.email === envAdminEmail),
      };

  usersByUid.set(adminRecord.uid, adminRecord);
  org.bootstrapLocked = true;

  recordAuditEvent({
    orgId,
    actorEmail: adminRecord.email,
    actorRole: 'soc_admin',
    action: 'ADMIN_BOOTSTRAP',
    target: adminRecord.email,
    outcome: 'ALLOW',
    details: 'Initial SOC Administrator claimed via verified Firebase Auth identity; bootstrap locked.',
  });

  return { ok: true, user: toAuthUser(adminRecord) };
}

/**
 * Syncs an authenticated Firebase user into the server-side RBAC store.
 * PRINCIPLE OF LEAST PRIVILEGE:
 * - Never trusts any role sent by the frontend.
 * - Newly registered users ALWAYS receive 'tier1_analyst' (unless explicitly matching
 *   server-side SOC_ADMIN_EMAIL env var with verified email).
 */
export function syncAuthenticatedFirebaseUser(params: {
  token: VerifiedFirebaseToken;
  fullName?: unknown;
  orgId?: string;
}): { ok: true; user: AuthUser; created: boolean } | { ok: false; status: number; error: string } {
  const orgId = params.orgId || DEFAULT_ORG_ID;
  const org = ensureOrganization(orgId, orgId === DEFAULT_ORG_ID ? 'AcmeCorp SOC' : orgId);
  const now = new Date().toISOString();

  const existing = usersByUid.get(params.token.uid);
  if (existing) {
    if (existing.status !== 'active') {
      recordAuditEvent({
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

    existing.email = params.token.email;
    existing.emailVerified = params.token.emailVerified;
    existing.lastLoginAt = now;
    if (typeof params.fullName === 'string' && params.fullName.trim().length >= 2) {
      existing.fullName = params.fullName.trim().slice(0, 80);
    }

    // If SOC_ADMIN_EMAIL is explicitly configured and verified, enforce env admin role
    const envAdminEmail = getEnvAdminEmail();
    if (
      existing.orgId === DEFAULT_ORG_ID &&
      envAdminEmail &&
      existing.email === envAdminEmail &&
      existing.emailVerified
    ) {
      existing.role = 'soc_admin';
      existing.isEnvManaged = true;
      org.bootstrapLocked = true;
    }

    recordAuditEvent({
      orgId: existing.orgId,
      actorEmail: existing.email,
      actorRole: existing.role,
      action: 'USER_LOGIN',
      target: existing.email,
      outcome: 'ALLOW',
      details: `Authenticated via Firebase (${params.token.signInProvider || 'firebase'}) with ${existing.role} role.`,
    });

    return { ok: true, user: toAuthUser(existing), created: false };
  }

  const envAdminEmail = getEnvAdminEmail();
  const isEnvAdmin =
    orgId === DEFAULT_ORG_ID &&
    Boolean(envAdminEmail) &&
    params.token.email === envAdminEmail &&
    params.token.emailVerified;

  const assignedRole: UserRole = isEnvAdmin ? 'soc_admin' : 'tier1_analyst';
  if (isEnvAdmin) {
    org.bootstrapLocked = true;
  }

  const newUser: StoredUser = {
    id: params.token.uid,
    uid: params.token.uid,
    orgId,
    fullName: deriveDisplayName(params.token, params.fullName),
    email: params.token.email,
    emailVerified: params.token.emailVerified,
    role: assignedRole,
    status: 'active',
    createdAt: now,
    lastLoginAt: now,
    revokedAfterSec: 0,
    isEnvManaged: isEnvAdmin,
  };

  usersByUid.set(newUser.uid, newUser);

  recordAuditEvent({
    orgId,
    actorEmail: newUser.email,
    actorRole: assignedRole,
    action: 'USER_SIGNUP',
    target: newUser.email,
    outcome: 'ALLOW',
    details: isEnvAdmin
      ? 'Provisioned environment-configured SOC Administrator via Firebase Auth.'
      : 'Self-registered Firebase user provisioned with default least-privilege Tier-1 Analyst role.',
  });

  return { ok: true, user: toAuthUser(newUser), created: true };
}

export function getUserByUid(uid: string): AuthUser | null {
  const record = usersByUid.get(uid);
  return record ? toAuthUser(record) : null;
}

export function listUsersForOrg(orgId: string): AdminUserRecord[] {
  return Array.from(usersByUid.values())
    .filter((u) => u.orgId === orgId)
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
    .map(toAdminUserRecord);
}

function countActiveAdminsInOrg(orgId: string): number {
  let count = 0;
  for (const user of usersByUid.values()) {
    if (user.orgId === orgId && user.role === 'soc_admin' && user.status === 'active') {
      count += 1;
    }
  }
  return count;
}

export function updateUserRole(params: {
  actor: AuthUser;
  targetUid: string;
  newRole: unknown;
}): { ok: true; user: AdminUserRecord } | { ok: false; status: number; error: string } {
  if (typeof params.newRole !== 'string' || !VALID_ROLES.has(params.newRole as UserRole)) {
    return { ok: false, status: 400, error: 'Invalid target role.' };
  }

  const target = usersByUid.get(params.targetUid);
  if (!target) {
    return { ok: false, status: 404, error: 'User account not found.' };
  }

  // Enforce strict organization isolation
  if (target.orgId !== params.actor.orgId) {
    recordAuditEvent({
      orgId: params.actor.orgId,
      actorEmail: params.actor.email,
      actorRole: params.actor.role,
      action: 'CROSS_ORG_ROLE_CHANGE',
      target: target.email,
      outcome: 'DENY',
      details: `Blocked cross-organization role modification targeting user in ${target.orgId}.`,
    });
    return {
      ok: false,
      status: 403,
      error: 'Cross-organization access denied.',
    };
  }

  const nextRole = params.newRole as UserRole;
  if (target.isEnvManaged && nextRole !== 'soc_admin') {
    return {
      ok: false,
      status: 400,
      error: 'The environment-configured SOC Admin account cannot be demoted.',
    };
  }

  if (
    target.role === 'soc_admin' &&
    nextRole !== 'soc_admin' &&
    countActiveAdminsInOrg(target.orgId) <= 1
  ) {
    return {
      ok: false,
      status: 400,
      error: 'Cannot demote the last active SOC Administrator in this organization.',
    };
  }

  const previousRole = target.role;
  target.role = nextRole;

  recordAuditEvent({
    orgId: params.actor.orgId,
    actorEmail: params.actor.email,
    actorRole: params.actor.role,
    action: 'ROLE_UPDATED',
    target: target.email,
    outcome: 'ALLOW',
    details: `Changed role from ${previousRole} to ${nextRole}.`,
  });

  return { ok: true, user: toAdminUserRecord(target) };
}

export function updateUserStatus(params: {
  actor: AuthUser;
  targetUid: string;
  newStatus: unknown;
}): { ok: true; user: AdminUserRecord } | { ok: false; status: number; error: string } {
  if (params.newStatus !== 'active' && params.newStatus !== 'suspended') {
    return { ok: false, status: 400, error: 'Status must be "active" or "suspended".' };
  }

  const target = usersByUid.get(params.targetUid);
  if (!target) {
    return { ok: false, status: 404, error: 'User account not found.' };
  }

  if (target.orgId !== params.actor.orgId) {
    recordAuditEvent({
      orgId: params.actor.orgId,
      actorEmail: params.actor.email,
      actorRole: params.actor.role,
      action: 'CROSS_ORG_STATUS_CHANGE',
      target: target.email,
      outcome: 'DENY',
      details: `Blocked cross-organization status modification targeting user in ${target.orgId}.`,
    });
    return {
      ok: false,
      status: 403,
      error: 'Cross-organization access denied.',
    };
  }

  if (target.uid === params.actor.uid && params.newStatus === 'suspended') {
    return { ok: false, status: 400, error: 'You cannot suspend your own active admin account.' };
  }

  if (target.isEnvManaged && params.newStatus === 'suspended') {
    return {
      ok: false,
      status: 400,
      error: 'The environment-configured SOC Admin account cannot be suspended.',
    };
  }

  if (
    target.role === 'soc_admin' &&
    params.newStatus === 'suspended' &&
    countActiveAdminsInOrg(target.orgId) <= 1
  ) {
    return {
      ok: false,
      status: 400,
      error: 'Cannot suspend the last active SOC Administrator.',
    };
  }

  target.status = params.newStatus;
  if (params.newStatus === 'suspended') {
    revokeUserSessions(target.uid);
  }

  recordAuditEvent({
    orgId: params.actor.orgId,
    actorEmail: params.actor.email,
    actorRole: params.actor.role,
    action: params.newStatus === 'suspended' ? 'USER_SUSPENDED' : 'USER_REACTIVATED',
    target: target.email,
    outcome: 'ALLOW',
    details: `Account status set to ${params.newStatus}${params.newStatus === 'suspended' ? ' and active sessions revoked' : ''}.`,
  });

  return { ok: true, user: toAdminUserRecord(target) };
}

export function getOrgContextForOrg(orgId: string): OrganizationContext {
  const org = ensureOrganization(orgId, orgId === DEFAULT_ORG_ID ? 'AcmeCorp SOC' : orgId);
  return {
    ...org.context,
    vipExecutives: org.context.vipExecutives.map((v) => ({ ...v })),
  };
}

export function setOrgContextForOrg(
  orgId: string,
  next: OrganizationContext,
  actor: AuthUser
): OrganizationContext {
  const org = ensureOrganization(orgId, orgId === DEFAULT_ORG_ID ? 'AcmeCorp SOC' : orgId);
  org.context = {
    companyDomain: next.companyDomain,
    targetDepartment: next.targetDepartment,
    vipExecutives: next.vipExecutives.map((v) => ({ ...v })),
  };

  recordAuditEvent({
    orgId,
    actorEmail: actor.email,
    actorRole: actor.role,
    action: 'ORG_CONTEXT_UPDATED',
    target: org.context.companyDomain,
    outcome: 'ALLOW',
    details: `Updated org domain (${org.context.companyDomain}) and ${org.context.vipExecutives.length} VIP executives.`,
  });

  return getOrgContextForOrg(orgId);
}

// --- Case-Level & Organization-Level Isolated SOC Case Store ---

export function saveSocCase(params: {
  actor: AuthUser;
  headers: string;
  body: string;
  fileName?: string;
  report: TriageReport;
}): SocCaseRecord {
  const now = new Date().toISOString();
  const record: SocCaseRecord = {
    id: params.report.id,
    orgId: params.actor.orgId,
    ownerUid: params.actor.uid,
    ownerEmail: params.actor.email,
    label: params.report.subjectSummary || params.fileName || 'Reported Email Triage',
    headers: params.headers,
    body: params.body,
    fileName: params.fileName,
    report: params.report,
    analystNotes: [],
    createdAt: now,
    updatedAt: now,
  };

  casesById.set(record.id, record);

  // Trim oldest cases per org if cap exceeded
  const orgCases = Array.from(casesById.values())
    .filter((c) => c.orgId === params.actor.orgId)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  if (orgCases.length > MAX_CASES_PER_ORG) {
    for (const stale of orgCases.slice(MAX_CASES_PER_ORG)) {
      casesById.delete(stale.id);
    }
  }

  return record;
}

export function listCasesForUser(user: AuthUser): SocCaseRecord[] {
  const canReadOrgCases = roleHasPermission(user.role, 'cases:read_org');
  return Array.from(casesById.values())
    .filter((c) => {
      if (c.orgId !== user.orgId) return false;
      if (canReadOrgCases) return true;
      return c.ownerUid === user.uid;
    })
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
    .slice(0, 50)
    .map((c) => ({
      ...c,
      report: filterReportForRole(c.report, user.role),
    }));
}

export function getCaseForUser(
  caseId: string,
  user: AuthUser
): { ok: true; record: SocCaseRecord } | { ok: false; status: number; error: string } {
  const record = casesById.get(caseId);
  if (!record) {
    return { ok: false, status: 404, error: 'SOC case not found.' };
  }

  if (record.orgId !== user.orgId) {
    recordAuditEvent({
      orgId: user.orgId,
      actorEmail: user.email,
      actorRole: user.role,
      action: 'CROSS_ORG_CASE_ACCESS',
      target: caseId,
      outcome: 'DENY',
      details: `Blocked cross-organization case access targeting org ${record.orgId}.`,
    });
    return { ok: false, status: 403, error: 'Cross-organization case access denied.' };
  }

  const canReadOrgCases = roleHasPermission(user.role, 'cases:read_org');
  if (!canReadOrgCases && record.ownerUid !== user.uid) {
    recordAuditEvent({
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

  return {
    ok: true,
    record: {
      ...record,
      report: filterReportForRole(record.report, user.role),
    },
  };
}

export function addAnalystNoteToCase(params: {
  caseId: string;
  actor: AuthUser;
  content: unknown;
}): { ok: true; note: AnalystNote } | { ok: false; status: number; error: string } {
  const access = getCaseForUser(params.caseId, params.actor);
  if (!access.ok) return access;

  const text = typeof params.content === 'string' ? params.content.trim().slice(0, 2000) : '';
  if (!text) {
    return { ok: false, status: 400, error: 'Analyst note cannot be empty.' };
  }

  const stored = casesById.get(params.caseId)!;
  const note: AnalystNote = {
    id: crypto.randomUUID(),
    authorUid: params.actor.uid,
    authorEmail: params.actor.email,
    authorRole: params.actor.role,
    content: text,
    createdAt: new Date().toISOString(),
  };

  stored.analystNotes.push(note);
  stored.updatedAt = note.createdAt;

  recordAuditEvent({
    orgId: params.actor.orgId,
    actorEmail: params.actor.email,
    actorRole: params.actor.role,
    action: 'CASE_NOTE_ADDED',
    target: params.caseId,
    outcome: 'ALLOW',
    details: `Added analyst note to case ${params.caseId.slice(0, 8)}.`,
  });

  return { ok: true, note };
}

export function deleteCaseForUser(
  caseId: string,
  user: AuthUser
): { ok: true } | { ok: false; status: number; error: string } {
  const record = casesById.get(caseId);
  if (!record) {
    return { ok: false, status: 404, error: 'SOC case not found.' };
  }

  if (record.orgId !== user.orgId) {
    recordAuditEvent({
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

  casesById.delete(caseId);
  return { ok: true };
}

export function roleHasPermission(role: UserRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role].includes(permission);
}

/**
 * Server-side Principle of Least Privilege response filter.
 * Strips raw SIEM hunt queries and executable containment commands for roles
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
 * Resets in-memory RBAC, organization, case, and revocation state for automated tests.
 */
export function resetStoreForTesting(): void {
  organizations.clear();
  usersByUid.clear();
  casesById.clear();
  auditLog.length = 0;
  revokedTokenHashes.clear();
  seedDefaultOrg();
}
