import type { AnalystNote, AuditLogEntry, AuthUser } from '../types/auth.ts';
import type { CaseStatus, TriageReport } from '../types/triage.ts';
import { defangIoCValue, defangNarrativeText } from './defang.ts';

export interface InvestigationReport22Sections {
  schemaVersion: '2.0';
  sectionCount: 22;
  sections: {
    '1_case_id': string;
    '2_timestamp': {
      analyzedAt: string;
      generatedAt: string;
    };
    '3_analyst_info': {
      ownerEmail: string;
      ownerRole: string;
      assignedToEmail: string;
      organizationId: string;
      caseStatus: CaseStatus;
    };
    '4_email_summary': {
      subject: string;
      from: string;
      to: string;
      cc: string;
      replyTo: string;
      returnPath: string;
      dateHeader: string;
      messageId: string;
      fileName: string;
    };
    '5_verdict': TriageReport['verdict'];
    '6_severity': string;
    '7_priority': string;
    '8_confidence_with_limitations': {
      confidenceScore: number;
      limitations: string;
    };
    '9_executive_summary': {
      rationale: string[];
      recommendedAction: string;
      analysisMode: string;
    };
    '10_spf_dkim_dmarc_analysis': {
      spf: string;
      dkim: string;
      dmarc: string;
      dmarcPolicy: string;
      spfAligned: boolean;
      dkimAligned: boolean;
      dkimVerificationNote: string;
    };
    '11_header_forensics': {
      originatingIp: string;
      receivedHopCount: number;
      receivedChain: string[];
      anomalies: string[];
    };
    '12_sender_domain_analysis': {
      alignmentStatus: string;
      alignmentDetails: string;
      thirdPartyMailerNote: string;
      groundingSummary: string;
      groundingSources: Array<{ title: string; domain: string }>;
    };
    '13_url_analysis': {
      totalUrls: number;
      defangedUrls: Array<{ value: string; severity: string; riskReason: string }>;
    };
    '14_attachment_analysis': {
      executionPolicy: 'PASSIVE_METADATA_AND_HASH_ONLY_NEVER_EXECUTED';
      totalAttachments: number;
      attachments: Array<{
        filename: string;
        contentType: string;
        disposition: string;
        sizeBytes: number;
        sha256: string;
      }>;
    };
    '15_bec_indicators': {
      suspectedBec: boolean;
      dmarcPassAccountCompromiseNote: string;
      indicators: string[];
    };
    '16_prompt_injection_findings': {
      detected: boolean;
      details: string;
    };
    '17_context_aware_defanged_iocs': Array<{
      type: string;
      value: string;
      severity: string;
      riskReason: string;
    }>;
    '18_mitre_attack_mapping': {
      primary: TriageReport['mitreAttack'];
      techniques: NonNullable<TriageReport['mitreTechniques']>;
    };
    '19_evidence_references': {
      references: string[];
      investigationGaps: string[];
    };
    '20_recommended_response': {
      recommendedAction: string;
      playbookSteps: Array<{
        phase: string;
        title: string;
        owner: string;
        action: string;
        requiresAnalystReview: boolean;
      }>;
      employeeResponseDraft: {
        subject: string;
        body: string;
      };
    };
    '21_analyst_notes': Array<{
      id: string;
      authorEmail: string;
      authorRole: string;
      createdAt: string;
      content: string;
    }>;
    '22_audit_investigation_history': Array<{
      timestamp: string;
      actorEmail: string;
      actorRole: string;
      action: string;
      outcome: string;
      details: string;
    }>;
  };
}

export interface Build22SectionReportInput {
  caseId: string;
  caseStatus?: CaseStatus;
  fileName?: string | null;
  report: TriageReport;
  analyst?: Pick<AuthUser, 'email' | 'role' | 'orgId'> | null;
  ownerEmail?: string;
  assignedToEmail?: string | null;
  analystNotes?: AnalystNote[];
  auditHistory?: AuditLogEntry[];
}

/**
 * Builds the complete, deterministic 22-section SOC Phishing & BEC Investigation Report.
 * All URLs, domains, emails, and IPs are context-aware defanged while preserving hashes,
 * filenames, timestamps, and MITRE IDs.
 */
export function build22SectionInvestigationReport(
  input: Build22SectionReportInput
): InvestigationReport22Sections {
  const { report } = input;
  const auth = report.authForensics;
  const generatedAt = new Date().toISOString();

  const defangedIocs = report.iocs.map((ioc) => ({
    type: ioc.type,
    value: defangIoCValue(ioc.value, ioc.type),
    severity: ioc.severity,
    riskReason: defangNarrativeText(ioc.riskReason),
  }));

  const urlIocs = defangedIocs.filter((i) => i.type === 'URL');
  const becAnomalies = auth.anomalies.filter((a) =>
    /bec|impersonat|gift\s*card|wire|bank|invoice|payroll|vip|compromised\s+account/i.test(a)
  );
  const suspectedBec = report.verdict === 'SUSPICIOUS_BEC' || becAnomalies.length > 0;

  const dmarcPassAccountCompromiseNote =
    auth.dmarc === 'PASS' && suspectedBec
      ? 'DMARC PASS observed alongside BEC/social-engineering indicators — evaluate for compromised internal or partner account.'
      : auth.dmarc === 'PASS'
        ? 'DMARC PASS is not treated as sole proof of legitimacy; evaluated for BEC and account compromise signals.'
        : 'DMARC did not pass; sender authenticity could not be established from headers alone.';

  const techniques =
    report.mitreTechniques && report.mitreTechniques.length > 0
      ? report.mitreTechniques
      : [report.mitreAttack];

  return {
    schemaVersion: '2.0',
    sectionCount: 22,
    sections: {
      '1_case_id': input.caseId || report.id,
      '2_timestamp': {
        analyzedAt: report.analyzedAt,
        generatedAt,
      },
      '3_analyst_info': {
        ownerEmail: input.ownerEmail ?? input.analyst?.email ?? 'unassigned',
        ownerRole: input.analyst?.role ?? 'tier1_analyst',
        assignedToEmail: input.assignedToEmail ?? input.ownerEmail ?? input.analyst?.email ?? 'Unassigned',
        organizationId: input.analyst?.orgId ?? 'demo-org',
        caseStatus: input.caseStatus ?? 'NEW',
      },
      '4_email_summary': {
        subject: defangNarrativeText(report.subjectSummary),
        from: defangNarrativeText(auth.fromAddress),
        to: defangNarrativeText(auth.toAddress || 'Not specified'),
        cc: defangNarrativeText(auth.ccAddress || 'Not specified'),
        replyTo: defangNarrativeText(auth.replyToAddress),
        returnPath: defangNarrativeText(auth.returnPath),
        dateHeader: auth.dateHeader || 'Not specified',
        messageId: auth.messageId || 'Not specified',
        fileName: input.fileName || 'Direct Paste / EML Input',
      },
      '5_verdict': report.verdict,
      '6_severity': report.severity ?? 'INFO',
      '7_priority': report.priority ?? 'P4',
      '8_confidence_with_limitations': {
        confidenceScore: report.confidenceScore,
        limitations: defangNarrativeText(
          report.confidenceLimitations ||
            'Cryptographic DKIM verification, live URL detonation, and attachment sandboxing are not performed locally.'
        ),
      },
      '9_executive_summary': {
        rationale: report.executiveRationale.map((r) => defangNarrativeText(r)),
        recommendedAction: defangNarrativeText(report.recommendedAction),
        analysisMode: report.analysisMode ?? 'GEMINI_AI',
      },
      '10_spf_dkim_dmarc_analysis': {
        spf: auth.spf,
        dkim: auth.dkim,
        dmarc: auth.dmarc,
        dmarcPolicy: auth.dmarcPolicy ?? 'unknown',
        spfAligned: Boolean(auth.spfAligned),
        dkimAligned: Boolean(auth.dkimAligned),
        dkimVerificationNote: defangNarrativeText(
          auth.dkimVerificationNote ||
            'DKIM status is header-reported only; local cryptographic RSA/Ed25519 signature verification was not performed.'
        ),
      },
      '11_header_forensics': {
        originatingIp: defangNarrativeText(auth.originatingIp),
        receivedHopCount: auth.receivedChain?.length ?? 0,
        receivedChain: (auth.receivedChain ?? []).map((h) => defangNarrativeText(h)),
        anomalies: auth.anomalies.map((a) => defangNarrativeText(a)),
      },
      '12_sender_domain_analysis': {
        alignmentStatus: auth.alignmentStatus,
        alignmentDetails: defangNarrativeText(auth.alignmentDetails),
        thirdPartyMailerNote: defangNarrativeText(
          auth.thirdPartyMailerNote || 'No recognized third-party ESP relay calibration required.'
        ),
        groundingSummary: defangNarrativeText(report.groundingSummary),
        groundingSources: report.groundingSources,
      },
      '13_url_analysis': {
        totalUrls: urlIocs.length,
        defangedUrls: urlIocs.map(({ value, severity, riskReason }) => ({
          value,
          severity,
          riskReason,
        })),
      },
      '14_attachment_analysis': {
        executionPolicy: 'PASSIVE_METADATA_AND_HASH_ONLY_NEVER_EXECUTED',
        totalAttachments: auth.attachments?.length ?? 0,
        attachments: (auth.attachments ?? []).map((att) => ({
          filename: att.filename,
          contentType: att.contentType,
          disposition: att.disposition,
          sizeBytes: att.sizeBytes,
          sha256: att.sha256,
        })),
      },
      '15_bec_indicators': {
        suspectedBec,
        dmarcPassAccountCompromiseNote,
        indicators: becAnomalies.map((a) => defangNarrativeText(a)),
      },
      '16_prompt_injection_findings': {
        detected: report.promptInjectionDetected,
        details: defangNarrativeText(
          report.promptInjectionDetails ||
            'No prompt-injection evasion indicators detected in scanned headers, body, OCR, or QR payloads.'
        ),
      },
      '17_context_aware_defanged_iocs': defangedIocs,
      '18_mitre_attack_mapping': {
        primary: report.mitreAttack,
        techniques,
      },
      '19_evidence_references': {
        references: (report.evidenceReferences ?? []).map((r) => defangNarrativeText(r)),
        investigationGaps: (report.investigationGaps ?? []).map((g) => defangNarrativeText(g)),
      },
      '20_recommended_response': {
        recommendedAction: defangNarrativeText(report.recommendedAction),
        playbookSteps: (report.remediationPlaybook ?? []).map((step) => ({
          phase: step.phase,
          title: defangNarrativeText(step.title),
          owner: step.owner,
          action: defangNarrativeText(step.action),
          requiresAnalystReview: Boolean(step.requiresAnalystReview ?? true),
        })),
        employeeResponseDraft: {
          subject: defangNarrativeText(report.employeeResponseDraft.subject),
          body: defangNarrativeText(report.employeeResponseDraft.body),
        },
      },
      '21_analyst_notes': (input.analystNotes ?? []).map((n) => ({
        id: n.id,
        authorEmail: n.authorEmail,
        authorRole: n.authorRole,
        createdAt: n.createdAt,
        content: defangNarrativeText(n.content),
      })),
      '22_audit_investigation_history': (input.auditHistory ?? []).map((entry) => ({
        timestamp: entry.timestamp,
        actorEmail: entry.actorEmail,
        actorRole: entry.actorRole,
        action: entry.action,
        outcome: entry.outcome,
        details: defangNarrativeText(entry.details),
      })),
    },
  };
}

/**
 * Formats the 22-section investigation report as clean, analyst-ready Markdown.
 */
export function render22SectionMarkdown(doc: InvestigationReport22Sections): string {
  const s = doc.sections;
  const lines: string[] = [
    '# SOC Phishing & BEC Investigation Report',
    '',
    '## 1. Case ID',
    `- **Case ID:** \`${s['1_case_id']}\``,
    '',
    '## 2. Timestamp',
    `- **Analyzed At (UTC):** ${s['2_timestamp'].analyzedAt}`,
    `- **Report Exported At (UTC):** ${s['2_timestamp'].generatedAt}`,
    '',
    '## 3. Analyst Information',
    `- **Case Owner:** ${s['3_analyst_info'].ownerEmail} (${s['3_analyst_info'].ownerRole})`,
    `- **Assigned Responder:** ${s['3_analyst_info'].assignedToEmail}`,
    `- **Organization ID:** \`${s['3_analyst_info'].organizationId}\``,
    `- **Lifecycle Status:** \`${s['3_analyst_info'].caseStatus}\``,
    '',
    '## 4. Email Summary',
    `- **Subject:** ${s['4_email_summary'].subject}`,
    `- **From:** ${s['4_email_summary'].from}`,
    `- **To:** ${s['4_email_summary'].to}`,
    `- **CC:** ${s['4_email_summary'].cc}`,
    `- **Reply-To:** ${s['4_email_summary'].replyTo}`,
    `- **Return-Path:** ${s['4_email_summary'].returnPath}`,
    `- **Date Header:** ${s['4_email_summary'].dateHeader}`,
    `- **Message-ID:** \`${s['4_email_summary'].messageId}\``,
    `- **Source Evidence File:** ${s['4_email_summary'].fileName}`,
    '',
    '## 5. Verdict',
    `- **Classification:** **${s['5_verdict']}**`,
    '',
    '## 6. Severity',
    `- **Severity:** **${s['6_severity']}**`,
    '',
    '## 7. Priority',
    `- **Incident Priority:** **${s['7_priority']}**`,
    '',
    '## 8. Confidence & Limitations',
    `- **Confidence Score:** ${s['8_confidence_with_limitations'].confidenceScore}%`,
    `- **Analytical Limitations:** ${s['8_confidence_with_limitations'].limitations}`,
    '',
    '## 9. Executive Summary',
    `- **Recommended Action:** ${s['9_executive_summary'].recommendedAction}`,
    `- **Analysis Engine:** ${s['9_executive_summary'].analysisMode}`,
    ...s['9_executive_summary'].rationale.map((item) => `- ${item}`),
    '',
    '## 10. SPF / DKIM / DMARC Analysis',
    `- **SPF:** \`${s['10_spf_dkim_dmarc_analysis'].spf}\` (Aligned: ${s['10_spf_dkim_dmarc_analysis'].spfAligned ? 'YES' : 'NO'})`,
    `- **DKIM:** \`${s['10_spf_dkim_dmarc_analysis'].dkim}\` (Aligned: ${s['10_spf_dkim_dmarc_analysis'].dkimAligned ? 'YES' : 'NO'})`,
    `- **DMARC:** \`${s['10_spf_dkim_dmarc_analysis'].dmarc}\` (Policy: \`p=${s['10_spf_dkim_dmarc_analysis'].dmarcPolicy}\`)`,
    `- **DKIM Verification Scope:** ${s['10_spf_dkim_dmarc_analysis'].dkimVerificationNote}`,
    '',
    '## 11. Header Forensics',
    `- **Originating Relay IP (Defanged):** \`${s['11_header_forensics'].originatingIp}\``,
    `- **Received Hop Count:** ${s['11_header_forensics'].receivedHopCount}`,
    ...(s['11_header_forensics'].anomalies.length > 0
      ? s['11_header_forensics'].anomalies.map((a) => `- **Anomaly:** ${a}`)
      : ['- No header anomalies recorded.']),
    '',
    '## 12. Sender & Domain Analysis',
    `- **Header Alignment:** ${s['12_sender_domain_analysis'].alignmentStatus} — ${s['12_sender_domain_analysis'].alignmentDetails}`,
    `- **Third-Party ESP Calibration:** ${s['12_sender_domain_analysis'].thirdPartyMailerNote}`,
    `- **Domain Grounding:** ${s['12_sender_domain_analysis'].groundingSummary}`,
    '',
    '## 13. URL Analysis',
    `- **Extracted URLs (Defanged, Never Fetched):** ${s['13_url_analysis'].totalUrls}`,
    ...(s['13_url_analysis'].defangedUrls.length > 0
      ? s['13_url_analysis'].defangedUrls.map(
          (u) => `- \`${u.value}\` [${u.severity}] — ${u.riskReason}`
        )
      : ['- No external URLs extracted.']),
    '',
    '## 14. Attachment Analysis',
    `- **Handling Policy:** Passive metadata and SHA-256 hashing only (never executed)`,
    `- **Attachments Detected:** ${s['14_attachment_analysis'].totalAttachments}`,
    ...(s['14_attachment_analysis'].attachments.length > 0
      ? s['14_attachment_analysis'].attachments.map(
          (a) => `- \`${a.filename}\` (${a.contentType}, ${a.sizeBytes} bytes) — SHA-256: \`${a.sha256}\``
        )
      : ['- No MIME attachments present.']),
    '',
    '## 15. BEC Indicators',
    `- **Suspected BEC:** ${s['15_bec_indicators'].suspectedBec ? 'YES' : 'NO'}`,
    `- **Account Compromise Note:** ${s['15_bec_indicators'].dmarcPassAccountCompromiseNote}`,
    ...(s['15_bec_indicators'].indicators.length > 0
      ? s['15_bec_indicators'].indicators.map((b) => `- ${b}`)
      : ['- No BEC impersonation indicators recorded.']),
    '',
    '## 16. Prompt Injection Findings',
    `- **Prompt Injection Detected:** ${s['16_prompt_injection_findings'].detected ? 'YES' : 'NO'}`,
    `- **Details:** ${s['16_prompt_injection_findings'].details}`,
    '',
    '## 17. Context-Aware Defanged IOCs',
    ...(s['17_context_aware_defanged_iocs'].length > 0
      ? [
          '| Type | Severity | Defanged Value | Risk Reason |',
          '| --- | --- | --- | --- |',
          ...s['17_context_aware_defanged_iocs'].map(
            (i) => `| ${i.type} | ${i.severity} | \`${i.value}\` | ${i.riskReason.replace(/\|/g, '/')} |`
          ),
        ]
      : ['- No indicators of compromise extracted.']),
    '',
    '## 18. MITRE ATT&CK Mapping',
    `- **Primary Technique:** \`${s['18_mitre_attack_mapping'].primary.techniqueId}\` — ${s['18_mitre_attack_mapping'].primary.techniqueName} (${s['18_mitre_attack_mapping'].primary.tactic})`,
    ...s['18_mitre_attack_mapping'].techniques.map(
      (t) => `- \`${t.techniqueId}\`: ${t.techniqueName} (${t.tactic})`
    ),
    '',
    '## 19. Evidence References',
    ...(s['19_evidence_references'].references.length > 0
      ? s['19_evidence_references'].references.map((r) => `- ${r}`)
      : ['- Raw SMTP headers and email body stored in case archive.']),
    ...(s['19_evidence_references'].investigationGaps.length > 0
      ? [
          '',
          '### Investigation Gaps & Follow-Up Checks',
          ...s['19_evidence_references'].investigationGaps.map((g) => `- ${g}`),
        ]
      : []),
    '',
    '## 20. Recommended Response',
    `- **Primary Action:** ${s['20_recommended_response'].recommendedAction}`,
    ...s['20_recommended_response'].playbookSteps.map(
      (step) => `- **[${step.phase}] ${step.title}** (${step.owner}): ${step.action}`
    ),
    '',
    '### Employee Response Draft',
    `- **Subject:** ${s['20_recommended_response'].employeeResponseDraft.subject}`,
    '',
    s['20_recommended_response'].employeeResponseDraft.body,
    '',
    '## 21. Analyst Notes',
    ...(s['21_analyst_notes'].length > 0
      ? s['21_analyst_notes'].map(
          (n) => `- **[${n.createdAt}] ${n.authorEmail} (${n.authorRole}):** ${n.content}`
        )
      : ['- No analyst notes recorded yet.']),
    '',
    '## 22. Audit & Investigation History',
    ...(s['22_audit_investigation_history'].length > 0
      ? s['22_audit_investigation_history'].map(
          (a) => `- **[${a.timestamp}] ${a.action} (${a.outcome})** by ${a.actorEmail} (${a.actorRole}): ${a.details}`
        )
      : ['- Initial triage record created.']),
    '',
  ];

  return lines.join('\n');
}
