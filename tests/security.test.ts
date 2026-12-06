import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, beforeEach, describe, it } from 'node:test';
import { createApiApp } from '../server.ts';
import {
  DEFAULT_ORG_ID,
  bootstrapFirstAdminWithFirebase,
  ensureOrganization,
  resetStoreForTesting,
  saveSocCase,
  syncAuthenticatedFirebaseUser,
} from '../server/authStore.ts';
import {
  TokenVerificationError,
  type VerifiedFirebaseToken,
} from '../server/firebaseAdmin.ts';
import {
  DEFAULT_ORGANIZATION_CONTEXT,
  SAMPLE_EMAIL_PRESETS,
} from '../src/data/sampleEmails.ts';
import { buildRuleBasedFallbackReport } from '../src/utils/localForensics.ts';

type TokenFixture =
  | { kind: 'valid'; claims: VerifiedFirebaseToken }
  | { kind: 'expired' }
  | { kind: 'revoked' };

const tokenFixtures = new Map<string, TokenFixture>();

function makeValidToken(
  tokenString: string,
  overrides: Partial<VerifiedFirebaseToken> & { uid: string; email: string }
): string {
  const nowSec = Math.floor(Date.now() / 1000);
  tokenFixtures.set(tokenString, {
    kind: 'valid',
    claims: {
      uid: overrides.uid,
      email: overrides.email.toLowerCase(),
      emailVerified: overrides.emailVerified ?? true,
      name: overrides.name ?? overrides.email.split('@')[0],
      authTime: overrides.authTime ?? nowSec,
      iat: overrides.iat ?? nowSec,
      exp: overrides.exp ?? nowSec + 3600,
      signInProvider: overrides.signInProvider ?? 'password',
    },
  });
  return tokenString;
}

async function mockVerifyToken(idToken: string): Promise<VerifiedFirebaseToken> {
  const fixture = tokenFixtures.get(idToken);
  if (!fixture) {
    throw new TokenVerificationError('INVALID', 'Invalid Firebase ID token.');
  }
  if (fixture.kind === 'expired') {
    throw new TokenVerificationError('EXPIRED', 'Firebase session token has expired.');
  }
  if (fixture.kind === 'revoked') {
    throw new TokenVerificationError('REVOKED', 'Firebase session has been revoked.');
  }
  return fixture.claims;
}

let server: http.Server;
let baseUrl = '';

async function apiRequest(
  method: string,
  route: string,
  options?: { token?: string; body?: unknown }
): Promise<{ status: number; json: Record<string, unknown> }> {
  const headers: Record<string, string> = {};
  if (options?.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options?.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: res.status, json };
}

describe('SOC Copilot Firebase Auth, Least-Privilege RBAC & Isolation Security Suite', () => {
  before(async () => {
    const app = createApiApp({ verifyToken: mockVerifyToken });
    server = http.createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Failed to bind ephemeral test port');
    }
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  beforeEach(() => {
    resetStoreForTesting();
    tokenFixtures.clear();
  });

  it('rejects unauthenticated and forged-token requests on all protected endpoints', async () => {
    const protectedEndpoints: Array<[string, string]> = [
      ['GET', '/api/auth/me'],
      ['GET', '/api/quota'],
      ['GET', '/api/org-context'],
      ['PUT', '/api/org-context'],
      ['GET', '/api/cases'],
      ['GET', '/api/admin/users'],
      ['GET', '/api/admin/audit-log'],
      ['POST', '/api/triage'],
    ];

    for (const [method, route] of protectedEndpoints) {
      const noAuth = await apiRequest(method, route, { body: method === 'POST' || method === 'PUT' ? {} : undefined });
      assert.equal(noAuth.status, 401, `${method} ${route} should reject missing token with 401`);

      const badToken = await apiRequest(method, route, {
        token: 'forged.jwt.token',
        body: method === 'POST' || method === 'PUT' ? {} : undefined,
      });
      assert.equal(badToken.status, 401, `${method} ${route} should reject invalid token with 401`);
    }
  });

  it('enforces one-time first-run admin bootstrap, email verification, and blocks self-escalation', async () => {
    const unverifiedToken = makeValidToken('tok.unverified.admin', {
      uid: 'uid-unverified',
      email: 'unverified@acmecorp.com',
      emailVerified: false,
    });
    const unverifiedBootstrap = await apiRequest('POST', '/api/auth/bootstrap-admin', {
      token: unverifiedToken,
      body: { fullName: 'Unverified User' },
    });
    assert.equal(unverifiedBootstrap.status, 403);

    // Legitimate first-run admin claim
    const adminToken = makeValidToken('tok.admin.1', {
      uid: 'uid-admin-1',
      email: 'admin@acmecorp.com',
      emailVerified: true,
    });
    const firstBootstrap = await apiRequest('POST', '/api/auth/bootstrap-admin', {
      token: adminToken,
      body: { fullName: 'Elena Vance' },
    });
    assert.equal(firstBootstrap.status, 201);
    assert.equal((firstBootstrap.json.user as { role: string }).role, 'soc_admin');

    // Second user attempting to claim first-run admin is blocked (409)
    const attackerToken = makeValidToken('tok.attacker.1', {
      uid: 'uid-attacker-1',
      email: 'attacker@acmecorp.com',
      emailVerified: true,
    });
    const secondBootstrap = await apiRequest('POST', '/api/auth/bootstrap-admin', {
      token: attackerToken,
      body: { fullName: 'Malicious User' },
    });
    assert.equal(secondBootstrap.status, 409);

    // Self-registration attempting to supply role: "soc_admin" MUST still receive tier1_analyst
    const signupRes = await apiRequest('POST', '/api/auth/sync', {
      token: attackerToken,
      body: { fullName: 'Self Escalator', role: 'soc_admin', orgId: 'org-other' },
    });
    assert.equal(signupRes.status, 201);
    const syncedUser = signupRes.json.user as { role: string; orgId: string };
    assert.equal(syncedUser.role, 'tier1_analyst');
    assert.equal(syncedUser.orgId, DEFAULT_ORG_ID);
  });

  it('blocks unauthorized role escalation and enforces Tier-1 / Tier-2 / SOC Admin least privilege', async () => {
    const adminToken = makeValidToken('tok.admin.rbac', {
      uid: 'uid-admin-rbac',
      email: 'admin@acmecorp.com',
    });
    await apiRequest('POST', '/api/auth/bootstrap-admin', {
      token: adminToken,
      body: { fullName: 'SOC Admin' },
    });

    const tier1Token = makeValidToken('tok.tier1.rbac', {
      uid: 'uid-tier1-rbac',
      email: 'tier1@acmecorp.com',
    });
    await apiRequest('POST', '/api/auth/sync', {
      token: tier1Token,
      body: { fullName: 'Tier1 Analyst' },
    });

    // Tier-1 cannot view admin users, promote themselves, read audit logs, or edit org policy
    assert.equal((await apiRequest('GET', '/api/admin/users', { token: tier1Token })).status, 403);
    assert.equal(
      (
        await apiRequest('PATCH', '/api/admin/users/uid-tier1-rbac/role', {
          token: tier1Token,
          body: { role: 'soc_admin' },
        })
      ).status,
      403
    );
    assert.equal((await apiRequest('GET', '/api/admin/audit-log', { token: tier1Token })).status, 403);
    assert.equal(
      (
        await apiRequest('PUT', '/api/org-context', {
          token: tier1Token,
          body: { companyDomain: 'evil.com', targetDepartment: 'Finance', vipExecutives: [] },
        })
      ).status,
      403
    );

    // SOC Admin promotes Tier-1 -> Tier-2 Responder
    const promoteRes = await apiRequest('PATCH', '/api/admin/users/uid-tier1-rbac/role', {
      token: adminToken,
      body: { role: 'tier2_responder' },
    });
    assert.equal(promoteRes.status, 200);
    assert.equal((promoteRes.json.user as { role: string }).role, 'tier2_responder');

    // Tier-2 STILL cannot edit org policy or manage users
    assert.equal(
      (
        await apiRequest('PUT', '/api/org-context', {
          token: tier1Token,
          body: { companyDomain: 'evil.com', targetDepartment: 'Finance', vipExecutives: [] },
        })
      ).status,
      403
    );
    assert.equal(
      (
        await apiRequest('PATCH', '/api/admin/users/uid-admin-rbac/role', {
          token: tier1Token,
          body: { role: 'tier1_analyst' },
        })
      ).status,
      403
    );

    // SOC Admin cannot demote the last active admin
    const selfDemote = await apiRequest('PATCH', '/api/admin/users/uid-admin-rbac/role', {
      token: adminToken,
      body: { role: 'tier2_responder' },
    });
    assert.equal(selfDemote.status, 400);

    // Verify audit log recorded both denials and admin promotion
    const auditRes = await apiRequest('GET', '/api/admin/audit-log', { token: adminToken });
    assert.equal(auditRes.status, 200);
    const entries = auditRes.json.entries as Array<{ action: string; outcome: string }>;
    assert.ok(entries.some((e) => e.action === 'ROLE_UPDATED' && e.outcome === 'ALLOW'));
    assert.ok(entries.some((e) => e.action === 'ACCESS_DENIED' && e.outcome === 'DENY'));
  });

  it('enforces case-level isolation within an org and strict cross-organization isolation', async () => {
    // Seed Org A (AcmeCorp): Admin A, Tier-1 A1, Tier-1 A2, Tier-2 A3
    const adminAToken = makeValidToken('tok.orgA.admin', {
      uid: 'uid-orgA-admin',
      email: 'admin@acmecorp.com',
    });
    await apiRequest('POST', '/api/auth/bootstrap-admin', {
      token: adminAToken,
      body: { fullName: 'OrgA Admin' },
    });

    const tier1AToken = makeValidToken('tok.orgA.t1a', {
      uid: 'uid-orgA-t1a',
      email: 'alice@acmecorp.com',
    });
    const tier1ASync = await apiRequest('POST', '/api/auth/sync', { token: tier1AToken });
    const tier1AUser = tier1ASync.json.user as Parameters<typeof saveSocCase>[0]['actor'];

    const tier1BToken = makeValidToken('tok.orgA.t1b', {
      uid: 'uid-orgA-t1b',
      email: 'bob@acmecorp.com',
    });
    await apiRequest('POST', '/api/auth/sync', { token: tier1BToken });

    const tier2AToken = makeValidToken('tok.orgA.t2', {
      uid: 'uid-orgA-t2',
      email: 'responder@acmecorp.com',
    });
    await apiRequest('POST', '/api/auth/sync', { token: tier2AToken });
    await apiRequest('PATCH', '/api/admin/users/uid-orgA-t2/role', {
      token: adminAToken,
      body: { role: 'tier2_responder' },
    });

    // Save a SOC case owned by Tier-1 Alice in Org A
    const sample = SAMPLE_EMAIL_PRESETS[0];
    const fullReport = buildRuleBasedFallbackReport({
      headers: sample.headers,
      body: sample.body,
      fileName: sample.fileName,
      orgContext: DEFAULT_ORGANIZATION_CONTEXT,
      quotaExhausted: 'DAILY',
      quotaMessage: 'test',
    });
    const savedCase = saveSocCase({
      actor: tier1AUser,
      headers: sample.headers,
      body: sample.body,
      fileName: sample.fileName,
      report: fullReport,
    });

    // Alice (owner, Tier-1) can read her own case, with SIEM & containment commands stripped server-side
    const aliceCase = await apiRequest('GET', `/api/cases/${savedCase.id}`, { token: tier1AToken });
    assert.equal(aliceCase.status, 200);
    const aliceReport = (aliceCase.json.caseRecord as { report: typeof fullReport }).report;
    assert.ok(aliceReport.siemQueries.splunkSpl.includes('Restricted'));
    assert.equal(
      aliceReport.remediationPlaybook?.some((s) => Boolean(s.commandOrRule)),
      false
    );

    // Bob (another Tier-1 in SAME org) is blocked from reading/noting/deleting Alice's case
    assert.equal(
      (await apiRequest('GET', `/api/cases/${savedCase.id}`, { token: tier1BToken })).status,
      403
    );
    assert.equal(
      (
        await apiRequest('POST', `/api/cases/${savedCase.id}/notes`, {
          token: tier1BToken,
          body: { content: 'Unauthorized note' },
        })
      ).status,
      403
    );

    // Org A Tier-2 Responder CAN read Alice's case (receiving full SIEM queries) and add notes
    const t2Case = await apiRequest('GET', `/api/cases/${savedCase.id}`, { token: tier2AToken });
    assert.equal(t2Case.status, 200);
    const t2Report = (t2Case.json.caseRecord as { report: typeof fullReport }).report;
    assert.ok(!t2Report.siemQueries.splunkSpl.includes('Restricted'));

    const t2Note = await apiRequest('POST', `/api/cases/${savedCase.id}/notes`, {
      token: tier2AToken,
      body: { content: 'Confirmed credential harvest; tenant purge initiated.' },
    });
    assert.equal(t2Note.status, 201);

    // Seed separate Organization B (Globex) with its own SOC Admin
    ensureOrganization('org-globex', 'Globex SOC', {
      companyDomain: 'globex.io',
      targetDepartment: 'Finance',
      vipExecutives: [],
    });
    const adminBToken = makeValidToken('tok.orgB.admin', {
      uid: 'uid-orgB-admin',
      email: 'admin@globex.io',
    });
    bootstrapFirstAdminWithFirebase({
      token: (tokenFixtures.get(adminBToken) as { kind: 'valid'; claims: VerifiedFirebaseToken }).claims,
      fullName: 'Globex Admin',
      orgId: 'org-globex',
    });

    // Org B Admin MUST NOT see Org A cases, users, or audit logs, and gets 403 on direct ID access
    const orgBCases = await apiRequest('GET', '/api/cases', { token: adminBToken });
    assert.equal(orgBCases.status, 200);
    assert.equal((orgBCases.json.cases as unknown[]).length, 0);

    assert.equal(
      (await apiRequest('GET', `/api/cases/${savedCase.id}`, { token: adminBToken })).status,
      403
    );
    assert.equal(
      (
        await apiRequest('POST', `/api/cases/${savedCase.id}/notes`, {
          token: adminBToken,
          body: { content: 'Cross-org injection' },
        })
      ).status,
      403
    );
    assert.equal(
      (await apiRequest('DELETE', `/api/cases/${savedCase.id}`, { token: adminBToken })).status,
      403
    );
    assert.equal(
      (
        await apiRequest('PATCH', '/api/admin/users/uid-orgA-t1a/role', {
          token: adminBToken,
          body: { role: 'soc_admin' },
        })
      ).status,
      403
    );

    const orgBUsers = await apiRequest('GET', '/api/admin/users', { token: adminBToken });
    assert.equal(orgBUsers.status, 200);
    const orgBEmails = (orgBUsers.json.users as Array<{ email: string }>).map((u) => u.email);
    assert.deepEqual(orgBEmails, ['admin@globex.io']);
  });

  it('immediately rejects expired, upstream-revoked, logged-out, and suspended sessions', async () => {
    const adminToken = makeValidToken('tok.admin.sess', {
      uid: 'uid-admin-sess',
      email: 'admin@acmecorp.com',
    });
    await apiRequest('POST', '/api/auth/bootstrap-admin', {
      token: adminToken,
      body: { fullName: 'SOC Admin' },
    });

    // Expired Firebase ID token -> 401 EXPIRED
    tokenFixtures.set('tok.expired.jwt', { kind: 'expired' });
    const expiredRes = await apiRequest('GET', '/api/auth/me', { token: 'tok.expired.jwt' });
    assert.equal(expiredRes.status, 401);
    assert.equal(expiredRes.json.code, 'EXPIRED');

    // Upstream revoked Firebase ID token -> 401 REVOKED
    tokenFixtures.set('tok.revoked.jwt', { kind: 'revoked' });
    const revokedRes = await apiRequest('GET', '/api/auth/me', { token: 'tok.revoked.jwt' });
    assert.equal(revokedRes.status, 401);
    assert.equal(revokedRes.json.code, 'REVOKED');

    // Analyst signs in, then signs out -> replaying the captured token returns 401 immediately
    const analystToken = makeValidToken('tok.analyst.logout', {
      uid: 'uid-analyst-logout',
      email: 'analyst@acmecorp.com',
    });
    await apiRequest('POST', '/api/auth/sync', { token: analystToken });
    assert.equal((await apiRequest('GET', '/api/auth/me', { token: analystToken })).status, 200);

    const logoutRes = await apiRequest('POST', '/api/auth/logout', { token: analystToken });
    assert.equal(logoutRes.status, 200);

    const replayAfterLogout = await apiRequest('GET', '/api/auth/me', { token: analystToken });
    assert.equal(replayAfterLogout.status, 401);

    // Suspended user's active token is immediately blocked even before token expiry
    const suspendedToken = makeValidToken('tok.analyst.suspend', {
      uid: 'uid-analyst-suspend',
      email: 'suspended@acmecorp.com',
    });
    syncAuthenticatedFirebaseUser({
      token: (tokenFixtures.get(suspendedToken) as { kind: 'valid'; claims: VerifiedFirebaseToken }).claims,
    });
    assert.equal((await apiRequest('GET', '/api/auth/me', { token: suspendedToken })).status, 200);

    const suspendRes = await apiRequest('PATCH', '/api/admin/users/uid-analyst-suspend/status', {
      token: adminToken,
      body: { status: 'suspended' },
    });
    assert.equal(suspendRes.status, 200);

    const afterSuspend = await apiRequest('GET', '/api/auth/me', { token: suspendedToken });
    assert.equal(afterSuspend.status, 403);
  });
});
