import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { after, describe, it } from 'node:test';
import { createApiApp } from '../server.ts';
import {
  bootstrapFirstAdminWithFirebase,
  cleanupTestOrganizations,
  ensureOrganization,
  getAuditLogForCase,
  getAuditLogForOrg,
  saveSocCase,
  syncAuthenticatedFirebaseUser,
  updateUserRole,
} from '../server/authStore.ts';
import {
  TokenVerificationError,
  type VerifiedFirebaseToken,
} from '../server/firebaseAdmin.ts';
import { DEMO_CASES, DEMO_ORGANIZATION_CONTEXT } from '../src/data/demoCases.ts';
import {
  build22SectionInvestigationReport,
  render22SectionMarkdown,
} from '../src/utils/investigationReport.ts';
import {
  buildRuleBasedFallbackReport,
  runLocalPreExtraction,
} from '../src/utils/localForensics.ts';
import {
  SIEM_REVIEW_BANNER,
  buildDeterministicSiemQueries,
} from '../src/utils/siemQueries.ts';
import {
  buildValidatedStix21Bundle,
  validateStix21Bundle,
  type Stix21Bundle,
} from '../src/utils/stixExport.ts';

type TokenFixture = { kind: 'valid'; claims: VerifiedFirebaseToken };

const tokenFixtures = new Map<string, TokenFixture>();
const createdTestOrgIds = new Set<string>();
const createdTestUids = new Set<string>();

function newTestOrgId(label: string): string {
  const id = `org-test-p56-${label}-${crypto.randomUUID().slice(0, 8)}`;
  createdTestOrgIds.add(id);
  return id;
}

function newTestUid(label: string): string {
  const uid = `uid-test-p56-${label}-${crypto.randomUUID().slice(0, 8)}`;
  createdTestUids.add(uid);
  return uid;
}

function makeValidToken(
  tokenString: string,
  overrides: Partial<VerifiedFirebaseToken> & { uid: string; email: string }
): string {
  const nowSec = Math.floor(Date.now() / 1000);
  createdTestUids.add(overrides.uid);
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
  return fixture.claims;
}

async function startTestServer(defaultOrgId: string): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const app = createApiApp({ verifyToken: mockVerifyToken, defaultOrgId });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

after(async () => {
  await cleanupTestOrganizations(
    Array.from(createdTestOrgIds),
    Array.from(createdTestUids)
  );
});

describe('Phase 5 & 6 — Synthetic .example Portfolio Demo Cases & Forensic Scenarios', () => {
  it('1. All 5 synthetic .example Demo Mode cases produce exact expected verdicts without live API or DB access', () => {
    assert.equal(DEMO_CASES.length, 5, 'Expected exactly 5 synthetic portfolio demo cases');

    const byId = new Map(DEMO_CASES.map((c) => [c.id, c]));

    const msPhish = byId.get('demo-case-01-ms-phish');
    assert.ok(msPhish);
    assert.equal(msPhish.report.verdict, 'MALICIOUS');
    assert.match(msPhish.headers, /login-verify\.microsoft-security-alert\.example/);

    const ceoBec = byId.get('demo-case-02-ceo-giftcard-bec');
    assert.ok(ceoBec);
    assert.equal(ceoBec.report.verdict, 'SUSPICIOUS_BEC');
    assert.match(ceoBec.headers, /ceo-office@corp-holdings\.example/);

    const vendorBec = byId.get('demo-case-03-vendor-invoice-bec');
    assert.ok(vendorBec);
    assert.equal(vendorBec.report.verdict, 'SUSPICIOUS_BEC');
    assert.match(vendorBec.headers, /billing@vendor-supplies\.example/);

    const promptInj = byId.get('demo-case-04-prompt-injection');
    assert.ok(promptInj);
    assert.equal(promptInj.report.verdict, 'MALICIOUS');
    assert.equal(promptInj.report.promptInjectionDetected, true);

    const legitSoftfail = byId.get('demo-case-05-legit-marketing-softfail');
    assert.ok(legitSoftfail);
    assert.equal(legitSoftfail.report.authForensics.spf, 'SOFTFAIL');
    assert.equal(legitSoftfail.report.authForensics.dkim, 'PASS');
    assert.equal(legitSoftfail.report.authForensics.dmarc, 'PASS');
    assert.equal(legitSoftfail.report.verdict, 'BENIGN');

    for (const demo of DEMO_CASES) {
      assert.equal(
        demo.report.verdict,
        demo.expectedVerdict,
        `Demo case ${demo.id} verdict mismatch`
      );
      assert.equal(demo.report.analysisMode, 'LOCAL_FALLBACK');
      assert.ok(demo.report.siemQueries.splunkSpl.includes(SIEM_REVIEW_BANNER));
      assert.ok(demo.report.siemQueries.sentinelKql.includes(SIEM_REVIEW_BANNER));
      assert.ok(demo.report.siemQueries.wazuhOpenSearch.includes(SIEM_REVIEW_BANNER));
    }
  });

  it('2. QR Quishing, SPF-fail forwarder, DMARC-pass compromised sender, and malicious nested MIME attachments evaluate deterministically', () => {
    // 2a. QR Quishing
    const qrReport = buildRuleBasedFallbackReport({
      headers: `From: "IT MFA Desk" <mfa-alerts@security-check.example>
To: analyst@corp-holdings.example
Subject: Scan QR code to re-enroll Microsoft Authenticator
Authentication-Results: mx.corp-holdings.example; spf=fail; dkim=none; dmarc=fail`,
      body: 'Scan the attached QR code immediately to prevent account suspension and verify your password.',
      decodedQrStrings: [
        'https://mfa-portal.credential-harvest.example/oauth/signin?user=analyst',
      ],
      orgContext: DEMO_ORGANIZATION_CONTEXT,
      quotaExhausted: 'NONE',
      quotaMessage: 'Test run',
    });
    assert.equal(qrReport.verdict, 'MALICIOUS');
    assert.ok(
      qrReport.iocs.some(
        (i) =>
          i.type === 'URL' &&
          i.value.includes('hxxps[:]//mfa-portal[.]credential-harvest[.]example')
      ),
      'Decoded QR phishing URL must be extracted and defanged'
    );

    // 2b. SPF Fail on legitimate forwarder -> NEVER MALICIOUS
    const forwarderReport = buildRuleBasedFallbackReport({
      headers: `From: colleague@partner-university.example
To: engineering@corp-holdings.example
Subject: Updated Agenda for Thursday Architecture Review
Authentication-Results: mx.corp-holdings.example; spf=fail smtp.mailfrom=partner-university.example; dkim=none; dmarc=none`,
      body: 'Hi team, here is the revised meeting agenda for Thursday at 2 PM. Please let us know if you want to add any discussion topics.',
      orgContext: DEMO_ORGANIZATION_CONTEXT,
      quotaExhausted: 'NONE',
      quotaMessage: 'Test run',
    });
    assert.notEqual(forwarderReport.verdict, 'MALICIOUS');
    assert.equal(forwarderReport.verdict, 'INCONCLUSIVE');
    assert.match(forwarderReport.confidenceLimitations ?? '', /SPF failure/i);

    // 2c. DMARC PASS on compromised sender (internal/vendor account takeover BEC)
    const compromisedReport = buildRuleBasedFallbackReport({
      headers: `From: "Elena Rostova" <elena.rostova@corp-holdings.example>
To: ap-team@corp-holdings.example
Reply-To: treasury-desk@external-wire-settlement.example
Subject: Urgent confidential wire transfer before 4 PM cutoff
Authentication-Results: mx.corp-holdings.example; spf=pass; dkim=pass header.d=corp-holdings.example; dmarc=pass (p=reject) header.from=corp-holdings.example`,
      body: 'Please initiate an urgent wire transfer of $92,000 today to our new bank account and routing number. Keep this confidential and do not call while I am in board negotiations.',
      orgContext: DEMO_ORGANIZATION_CONTEXT,
      quotaExhausted: 'NONE',
      quotaMessage: 'Test run',
    });
    assert.equal(compromisedReport.authForensics.dmarc, 'PASS');
    assert.equal(compromisedReport.verdict, 'SUSPICIOUS_BEC');
    assert.equal(compromisedReport.mitreAttack.techniqueId, 'T1534');

    // 2d. Malicious MIME nesting with disguised executable attachment (hashed passively, never executed)
    const nestedMimeBody = `MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="OUTER_BOUNDARY"

--OUTER_BOUNDARY
Content-Type: multipart/alternative; boundary="INNER_BOUNDARY"

--INNER_BOUNDARY
Content-Type: text/plain; charset="UTF-8"

Please open the attached invoice document immediately to verify payment.
--INNER_BOUNDARY--

--OUTER_BOUNDARY
Content-Type: application/octet-stream; name="Q4_Invoice_2026.pdf.exe"
Content-Disposition: attachment; filename="Q4_Invoice_2026.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
--OUTER_BOUNDARY--`;

    const pre = runLocalPreExtraction(
      `From: billing@fake-supplier.example\nSubject: Overdue Invoice Attachment\nContent-Type: multipart/mixed; boundary="OUTER_BOUNDARY"`,
      nestedMimeBody,
      DEMO_ORGANIZATION_CONTEXT
    );
    assert.ok(pre.attachments.length >= 1, 'Expected nested MIME attachment extraction');
    const exeAtt = pre.attachments.find((a) => a.filename === 'Q4_Invoice_2026.pdf.exe');
    assert.ok(exeAtt, 'Expected disguised double-extension attachment metadata');
    assert.match(exeAtt.sha256, /^[a-f0-9]{64}$/, 'Attachment must be passively SHA-256 hashed');

    const mimeReport = buildRuleBasedFallbackReport({
      headers: `From: billing@fake-supplier.example
Subject: Overdue Invoice Attachment
Content-Type: multipart/mixed; boundary="OUTER_BOUNDARY"
Authentication-Results: mx.corp-holdings.example; spf=fail; dkim=none; dmarc=fail`,
      body: nestedMimeBody,
      orgContext: DEMO_ORGANIZATION_CONTEXT,
      quotaExhausted: 'NONE',
      quotaMessage: 'Test run',
    });
    assert.equal(mimeReport.verdict, 'MALICIOUS');
    assert.equal(mimeReport.mitreAttack.techniqueId, 'T1566.001');
  });
});

describe('Phase 5 & 6 — SIEM Investigation Query Engine & Injection Escaping', () => {
  it('3. Generates syntax-valid Splunk SPL, Sentinel KQL, and Wazuh/OpenSearch queries with un-defanged IOCs and query-injection escaping', () => {
    const sha256 = 'a'.repeat(64);
    const queries = buildDeterministicSiemQueries({
      fromEmail: 'attacker[@]phish-login[.]example',
      replyToEmail: 'drop[@]reply-capture[.]example',
      returnPathEmail: 'bounce[@]relay-sender[.]example',
      subject: 'Urgent Invoice" | delete | eval pwn=1; \'; drop table EmailEvents; --',
      messageId: '<msg-991@phish-login.example>',
      originatingIp: '198[.]51[.]100[.]77',
      ipv4s: ['198[.]51[.]100[.]77'],
      ipv6s: ['2001[:]db8[:]85a3[:][:]8a2e[:]370[:]7334'],
      domains: ['phish-login[.]example', 'reply-capture[.]example'],
      urls: ['hxxps[:]//phish-login[.]example/oauth?next=1'],
      sha256Hashes: [sha256],
    });

    // Unexecuted analyst review banner present in all 3 SIEM engines
    assert.ok(queries.splunkSpl.includes(SIEM_REVIEW_BANNER));
    assert.ok(queries.sentinelKql.includes(SIEM_REVIEW_BANNER));
    assert.ok(queries.wazuhOpenSearch.includes(SIEM_REVIEW_BANNER));

    // Un-defanged raw IOCs inside query blocks (no [.] / hxxps[:]// inside queries)
    assert.ok(queries.splunkSpl.includes('attacker@phish-login.example'));
    assert.ok(queries.splunkSpl.includes('drop@reply-capture.example'));
    assert.ok(queries.splunkSpl.includes('bounce@relay-sender.example'));
    assert.ok(queries.splunkSpl.includes('198.51.100.77'));
    assert.ok(queries.splunkSpl.includes('2001:db8:85a3::8a2e:370:7334'));
    assert.ok(queries.splunkSpl.includes('https://phish-login.example/oauth?next=1'));
    assert.ok(queries.splunkSpl.includes('<msg-991@phish-login.example>'));
    assert.ok(queries.splunkSpl.includes(sha256));
    assert.match(queries.splunkSpl, /similar[- ]campaign/i);

    assert.ok(queries.sentinelKql.includes('EmailEvents'));
    assert.ok(queries.sentinelKql.includes('EmailUrlInfo'));
    assert.ok(queries.sentinelKql.includes('EmailAttachmentInfo'));
    assert.ok(queries.sentinelKql.includes('NetworkMessageId'));
    assert.ok(queries.sentinelKql.includes('2001:db8:85a3::8a2e:370:7334'));
    assert.ok(queries.sentinelKql.includes(sha256));

    assert.ok(queries.wazuhOpenSearch.includes('data.mail.from:"attacker@phish-login.example"'));
    assert.ok(queries.wazuhOpenSearch.includes('data.mail.message_id:"<msg-991@phish-login.example>"'));
    assert.ok(queries.wazuhOpenSearch.includes(`syscheck.sha256_after:"${sha256}"`));

    // Injection breakout neutralization: raw pipe `| delete` and unescaped KQL `; drop table` must NOT break out
    assert.ok(
      !queries.splunkSpl.includes('| delete'),
      'Splunk SPL must strip pipe command injection from subject literal'
    );
    assert.ok(
      !queries.sentinelKql.includes("'; drop table"),
      'Sentinel KQL must escape single quotes and strip statement semicolons'
    );
    assert.ok(
      !queries.wazuhOpenSearch.includes('subject:"Urgent Invoice" |'),
      'Wazuh Lucene query must escape quotes and strip breakout characters'
    );
  });
});

describe('Phase 5 & 6 — Backend STIX 2.1 RBAC, 22-Section Reports, Case Lifecycle & Malformed Uploads', () => {
  it('4. Enforces Tier-2+ RBAC & org_id isolation on STIX 2.1 export, validates OASIS STIX 2.1 structure, and logs STIX_EXPORTED', async () => {
    const orgA = newTestOrgId('stix-a');
    const orgB = newTestOrgId('stix-b');
    await ensureOrganization(orgA, 'Org A SOC');
    await ensureOrganization(orgB, 'Org B SOC');

    const adminAToken = makeValidToken(`tok-admin-a-${crypto.randomUUID()}`, {
      uid: newTestUid('admin-a'),
      email: 'admin-a@org-a.example',
    });
    const tier1AToken = makeValidToken(`tok-t1-a-${crypto.randomUUID()}`, {
      uid: newTestUid('t1-a'),
      email: 'tier1-a@org-a.example',
    });
    const tier2AToken = makeValidToken(`tok-t2-a-${crypto.randomUUID()}`, {
      uid: newTestUid('t2-a'),
      email: 'tier2-a@org-a.example',
    });
    const adminBToken = makeValidToken(`tok-admin-b-${crypto.randomUUID()}`, {
      uid: newTestUid('admin-b'),
      email: 'admin-b@org-b.example',
    });

    const adminARes = await bootstrapFirstAdminWithFirebase({
      token: (await mockVerifyToken(adminAToken)),
      orgId: orgA,
    });
    assert.equal(adminARes.ok, true);

    const tier1ARes = await syncAuthenticatedFirebaseUser({
      token: (await mockVerifyToken(tier1AToken)),
      orgId: orgA,
    });
    assert.equal(tier1ARes.ok, true);

    const tier2ARes = await syncAuthenticatedFirebaseUser({
      token: (await mockVerifyToken(tier2AToken)),
      orgId: orgA,
    });
    assert.equal(tier2ARes.ok, true);
    if (adminARes.ok && tier2ARes.ok) {
      const promote = await updateUserRole({
        actor: adminARes.user,
        targetUid: tier2ARes.user.uid,
        newRole: 'tier2_responder',
      });
      assert.equal(promote.ok, true);
    }

    const adminBRes = await bootstrapFirstAdminWithFirebase({
      token: (await mockVerifyToken(adminBToken)),
      orgId: orgB,
    });
    assert.equal(adminBRes.ok, true);

    // Seed a rich case in Org A with URL, domain, IPv4, IPv6, and SHA-256 attachment hash
    const sha256 = 'b'.repeat(64);
    const sampleReport = buildRuleBasedFallbackReport({
      headers: `From: "Billing" <billing@evil-portal.example>
To: victim@corp-holdings.example
Reply-To: collector@drop-box.example
Return-Path: <bounce@evil-portal.example>
Received: from mail.evil-portal.example (198.51.100.55) by mx.corp-holdings.example
Received: from v6.evil-portal.example (2001:db8:85a3::8a2e:370:7334) by mx.corp-holdings.example
Subject: Urgent Password Reset
Message-ID: <stix-test@evil-portal.example>
Authentication-Results: mx.corp-holdings.example; spf=fail; dkim=none; dmarc=fail`,
      body: `Verify credentials at https://evil-portal.example/login immediately. SHA-256: ${sha256}`,
      fileName: 'stix_case.eml',
      orgContext: DEMO_ORGANIZATION_CONTEXT,
      quotaExhausted: 'NONE',
      quotaMessage: 'Test case',
    });

    assert.ok(tier1ARes.ok);
    const savedCase = await saveSocCase({
      actor: tier1ARes.user,
      headers: 'From: billing@evil-portal.example',
      body: 'Verify credentials at https://evil-portal.example/login',
      fileName: 'stix_case.eml',
      report: sampleReport,
    });

    const srv = await startTestServer(orgA);
    try {
      // Unauthenticated -> 401
      const unauthRes = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/stix`);
      assert.equal(unauthRes.status, 401);

      // Tier-1 Analyst -> 403 (even on their own case!)
      const tier1Res = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/stix`, {
        headers: { Authorization: `Bearer ${tier1AToken}` },
      });
      assert.equal(tier1Res.status, 403);

      // Cross-org SOC Admin (Org B) -> 403
      const crossOrgRes = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/stix`, {
        headers: { Authorization: `Bearer ${adminBToken}` },
      });
      assert.equal(crossOrgRes.status, 403);

      // Same-org Tier-2 Responder -> 200 valid OASIS STIX 2.1 bundle
      const tier2Res = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/stix`, {
        headers: { Authorization: `Bearer ${tier2AToken}` },
      });
      assert.equal(tier2Res.status, 200);
      assert.match(tier2Res.headers.get('content-disposition') ?? '', /stix-2\.1-.*\.json/);

      const bundle = (await tier2Res.json()) as Stix21Bundle;
      const validation = validateStix21Bundle(bundle);
      assert.equal(validation.valid, true, `STIX validation errors: ${validation.errors.join('; ')}`);
      assert.equal(bundle.type, 'bundle');
      assert.equal('spec_version' in bundle, false, 'Outer STIX 2.1 bundle must not include spec_version');
      assert.ok(bundle.objects.every((o) => o.spec_version === '2.1'));

      const types = new Set(bundle.objects.map((o) => o.type));
      assert.ok(types.has('indicator'));
      assert.ok(types.has('observed-data'));
      assert.ok(types.has('relationship'));
      assert.ok(types.has('email-message'));
      assert.ok(types.has('email-addr'));
      assert.ok(types.has('domain-name'));
      assert.ok(types.has('ipv4-addr'));
      assert.ok(types.has('ipv6-addr'));
      assert.ok(types.has('url'));
      assert.ok(types.has('file'));

      // Verify based-on relationship links indicator -> observed-data
      const rel = bundle.objects.find((o) => o.type === 'relationship');
      assert.ok(rel);
      assert.equal(rel.relationship_type, 'based-on');
      assert.match(String(rel.source_ref), /^indicator--/);
      assert.match(String(rel.target_ref), /^observed-data--/);

      // Audit log records STIX_EXPORTED
      const caseAudit = await getAuditLogForCase(orgA, savedCase.id);
      assert.ok(
        caseAudit.some((e) => e.action === 'STIX_EXPORTED' && e.outcome === 'ALLOW'),
        'Expected STIX_EXPORTED audit log entry'
      );
    } finally {
      await srv.close();
    }
  });

  it('5. Enforces Case Lifecycle state machine (NEW->IN_PROGRESS->ESCALATED->RESOLVED->CLOSED), org-scoped assignment, audit logging, and 22-section MD/JSON reports', async () => {
    const orgA = newTestOrgId('wf-a');
    const orgB = newTestOrgId('wf-b');
    await ensureOrganization(orgA, 'Workflow Org A');
    await ensureOrganization(orgB, 'Workflow Org B');

    const adminAToken = makeValidToken(`tok-wf-admin-a-${crypto.randomUUID()}`, {
      uid: newTestUid('wf-admin-a'),
      email: 'admin@wf-a.example',
    });
    const tier1AToken = makeValidToken(`tok-wf-t1-a-${crypto.randomUUID()}`, {
      uid: newTestUid('wf-t1-a'),
      email: 'analyst@wf-a.example',
    });
    const adminBToken = makeValidToken(`tok-wf-admin-b-${crypto.randomUUID()}`, {
      uid: newTestUid('wf-admin-b'),
      email: 'admin@wf-b.example',
    });

    const adminARes = await bootstrapFirstAdminWithFirebase({
      token: (await mockVerifyToken(adminAToken)),
      orgId: orgA,
    });
    const tier1ARes = await syncAuthenticatedFirebaseUser({
      token: (await mockVerifyToken(tier1AToken)),
      orgId: orgA,
    });
    const adminBRes = await bootstrapFirstAdminWithFirebase({
      token: (await mockVerifyToken(adminBToken)),
      orgId: orgB,
    });
    assert.ok(adminARes.ok && tier1ARes.ok && adminBRes.ok);

    const savedCase = await saveSocCase({
      actor: tier1ARes.user,
      headers: DEMO_CASES[0].headers,
      body: DEMO_CASES[0].body,
      fileName: DEMO_CASES[0].fileName,
      report: { ...DEMO_CASES[0].report, id: crypto.randomUUID() },
    });

    const srv = await startTestServer(orgA);
    try {
      // Unauthenticated workflow & report endpoints -> 401
      assert.equal(
        (await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/workflow`, { method: 'PATCH' })).status,
        401
      );
      assert.equal(
        (await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/report`)).status,
        401
      );

      // Invalid transition NEW -> CLOSED rejected with 400
      const illegalJump = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/workflow`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminAToken}`,
        },
        body: JSON.stringify({ status: 'CLOSED' }),
      });
      assert.equal(illegalJump.status, 400);

      // Tier-1 cannot override verdict or assign cases -> 403
      const t1VerdictAttempt = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/workflow`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tier1AToken}`,
        },
        body: JSON.stringify({ verdict: 'BENIGN' }),
      });
      assert.equal(t1VerdictAttempt.status, 403);

      // Cross-org assignment blocked with 403
      const crossAssign = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/workflow`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminAToken}`,
        },
        body: JSON.stringify({ assignedToUid: adminBRes.user.uid }),
      });
      assert.equal(crossAssign.status, 403);

      // Full valid lifecycle: NEW -> IN_PROGRESS -> ESCALATED -> RESOLVED -> CLOSED
      const step1 = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/workflow`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tier1AToken}`,
        },
        body: JSON.stringify({ status: 'IN_PROGRESS' }),
      });
      assert.equal(step1.status, 200);

      // Add analyst note
      const noteRes = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/notes`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tier1AToken}`,
        },
        body: JSON.stringify({ content: 'Confirmed credential phishing landing page.' }),
      });
      assert.equal(noteRes.status, 201);

      const step2 = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/workflow`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminAToken}`,
        },
        body: JSON.stringify({
          status: 'ESCALATED',
          assignedToUid: adminARes.user.uid,
          verdict: 'SUSPICIOUS_BEC',
          verdictReason: 'Correlated with executive lure campaign.',
        }),
      });
      assert.equal(step2.status, 200);

      const step3 = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/workflow`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminAToken}`,
        },
        body: JSON.stringify({ status: 'RESOLVED' }),
      });
      assert.equal(step3.status, 200);

      const step4 = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/workflow`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminAToken}`,
        },
        body: JSON.stringify({ status: 'CLOSED' }),
      });
      assert.equal(step4.status, 200);

      // CLOSED is terminal -> further transition rejected with 400
      const afterClosed = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/workflow`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminAToken}`,
        },
        body: JSON.stringify({ status: 'IN_PROGRESS' }),
      });
      assert.equal(afterClosed.status, 400);

      // Verify audit log entries for status, assignment, verdict override, and cross-org denial
      const orgAudit = await getAuditLogForOrg(orgA);
      const actions = new Set(orgAudit.map((a) => a.action));
      assert.ok(actions.has('CASE_STATUS_UPDATED'));
      assert.ok(actions.has('CASE_ASSIGNED'));
      assert.ok(actions.has('CASE_VERDICT_UPDATED'));
      assert.ok(actions.has('CROSS_ORG_CASE_ASSIGNMENT'));

      // Verify 22-section JSON report export
      const jsonReportRes = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/report?format=json`, {
        headers: { Authorization: `Bearer ${adminAToken}` },
      });
      assert.equal(jsonReportRes.status, 200);
      const reportJson = (await jsonReportRes.json()) as {
        sectionCount: number;
        sections: Record<string, unknown>;
      };
      assert.equal(reportJson.sectionCount, 22);
      assert.equal(Object.keys(reportJson.sections).length, 22);
      assert.equal(reportJson.sections['1_case_id'], savedCase.id);
      assert.equal(reportJson.sections['5_verdict'], 'SUSPICIOUS_BEC');

      // Verify 22-section Markdown report export
      const mdReportRes = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/report?format=markdown`, {
        headers: { Authorization: `Bearer ${adminAToken}` },
      });
      assert.equal(mdReportRes.status, 200);
      const mdText = await mdReportRes.text();
      for (let i = 1; i <= 22; i += 1) {
        assert.ok(
          mdText.includes(`## ${i}.`),
          `Markdown report missing section heading "## ${i}."`
        );
      }
      assert.ok(mdText.includes('Confirmed credential phishing landing page.'));
      assert.ok(mdText.includes('CASE_STATUS_UPDATED'));

      // Cross-org report read blocked with 403
      const crossReport = await fetch(`${srv.baseUrl}/api/cases/${savedCase.id}/report`, {
        headers: { Authorization: `Bearer ${adminBToken}` },
      });
      assert.equal(crossReport.status, 403);
    } finally {
      await srv.close();
    }
  });

  it('6. Rejects malformed uploads (unsupported MIME, oversized fields, empty payload, malformed JSON) cleanly', async () => {
    const orgA = newTestOrgId('upload');
    await ensureOrganization(orgA, 'Upload Validation Org');

    const userToken = makeValidToken(`tok-upload-${crypto.randomUUID()}`, {
      uid: newTestUid('upload-user'),
      email: 'analyst@upload.example',
    });
    const userRes = await syncAuthenticatedFirebaseUser({
      token: (await mockVerifyToken(userToken)),
      orgId: orgA,
    });
    assert.ok(userRes.ok);

    const srv = await startTestServer(orgA);
    try {
      // 6a. Empty evidence payload -> 400
      const emptyRes = await fetch(`${srv.baseUrl}/api/triage`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${userToken}`,
        },
        body: JSON.stringify({ headers: '   ', body: '' }),
      });
      assert.equal(emptyRes.status, 400);

      // 6b. Unsupported executable/SVG MIME type -> 400
      const badMimeRes = await fetch(`${srv.baseUrl}/api/triage`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${userToken}`,
        },
        body: JSON.stringify({
          headers: 'From: a@b.example',
          screenshot: { mimeType: 'image/svg+xml', base64: 'PHN2Zz48L3N2Zz4=' },
        }),
      });
      assert.equal(badMimeRes.status, 400);

      // 6c. Oversized headers (>120 KB) -> 400
      const bigHeadersRes = await fetch(`${srv.baseUrl}/api/triage`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${userToken}`,
        },
        body: JSON.stringify({
          headers: 'X-Pad: ' + 'A'.repeat(125_000),
          body: 'hello',
        }),
      });
      assert.equal(bigHeadersRes.status, 400);

      // 6d. Malformed JSON -> 400
      const malformedJsonRes = await fetch(`${srv.baseUrl}/api/triage`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${userToken}`,
        },
        body: '{"headers": "unterminated',
      });
      assert.equal(malformedJsonRes.status, 400);
    } finally {
      await srv.close();
    }
  });

  it('7. Client-side STIX 2.1 validation and 22-section report generator pass structural invariants for all 5 Demo Mode cases', () => {
    for (const demo of DEMO_CASES) {
      const bundle = buildValidatedStix21Bundle(demo.report, { caseId: demo.id });
      const check = validateStix21Bundle(bundle);
      assert.equal(check.valid, true, `Demo STIX validation failed for ${demo.id}: ${check.errors.join(', ')}`);

      const doc = build22SectionInvestigationReport({
        caseId: demo.id,
        caseStatus: demo.status,
        fileName: demo.fileName,
        report: demo.report,
        assignedToEmail: demo.assignedToEmail,
        analystNotes: demo.analystNotes,
        auditHistory: demo.auditHistory,
      });
      assert.equal(doc.sectionCount, 22);
      const md = render22SectionMarkdown(doc);
      assert.ok(md.includes('## 1. Case ID'));
      assert.ok(md.includes('## 22. Audit & Investigation History'));
    }
  });
});
