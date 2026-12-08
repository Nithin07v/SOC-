import type {
  OrganizationContext,
  RemediationPhase,
  RemediationStep,
  VerdictType,
} from '../src/types/triage.ts';
import type { LocalPreExtractionSummary } from '../src/utils/localForensics.ts';

// Strict allowlist regular expressions — zero shell/PowerShell metacharacters permitted
const STRICT_EMAIL_REGEX =
  /^[a-zA-Z0-9._+-]{1,64}@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

const STRICT_DOMAIN_REGEX =
  /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

const STRICT_IPV4_REGEX =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

const STRICT_SHA256_REGEX = /^[a-f0-9]{64}$/;

const STRICT_TECHNIQUE_REGEX = /^[A-Z]\d{4}(?:\.\d{3})?$/;

const DANGEROUS_PS_CHARS_REGEX = /['"`$;|&<>(){}[\]#\r\n\\]/;

/**
 * Strictly validates an email address for safe inclusion in a PowerShell single-quoted literal.
 * Returns null if the value contains ANY quotes, subexpressions, pipes, semicolons, spaces, or invalid syntax.
 */
export function validateStrictEmail(raw: string | undefined | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  // Extract candidate inside angle brackets if present, otherwise use trimmed raw string
  const angleMatch = raw.match(/<([^<>]+)>/);
  const candidate = (angleMatch ? angleMatch[1] : raw).trim().toLowerCase();

  if (candidate.length === 0 || candidate.length > 254) return null;
  if (candidate.includes('..') || DANGEROUS_PS_CHARS_REGEX.test(candidate)) return null;
  if (!STRICT_EMAIL_REGEX.test(candidate)) return null;

  return candidate;
}

/**
 * Strictly validates a DNS domain name (lowercase ASCII hostname only).
 * Returns null if any non-hostname or shell metacharacter is present.
 */
export function validateStrictDomain(raw: string | undefined | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const candidate = raw
    .trim()
    .toLowerCase()
    .replace(/^https?(?:\[:\]|:)\/\//i, '')
    .replace(/^hxxps?(?:\[:\]|:)\/\//i, '')
    .replace(/\[\.\]/g, '.')
    .split('/')[0]
    .split(':')[0]
    .trim();

  if (!candidate || DANGEROUS_PS_CHARS_REGEX.test(candidate)) return null;
  if (!STRICT_DOMAIN_REGEX.test(candidate)) return null;
  return candidate;
}

/**
 * Strictly validates a public IPv4 address.
 */
export function validateStrictIpv4(raw: string | undefined | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const candidate = raw.trim().replace(/\[\.\]/g, '.');
  if (DANGEROUS_PS_CHARS_REGEX.test(candidate)) return null;
  if (!STRICT_IPV4_REGEX.test(candidate)) return null;
  const [a, b] = candidate.split('.').map(Number);
  if (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 169 && b === 254)
  ) {
    return null;
  }
  return candidate;
}

/**
 * Strictly validates a public IPv6 address (lowercase hex/colon only, no shell metacharacters).
 */
export function validateStrictIpv6(raw: string | undefined | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const candidate = raw.trim().toLowerCase().replace(/\[:\]/g, ':');
  if (!candidate || candidate.length > 45 || DANGEROUS_PS_CHARS_REGEX.test(candidate)) return null;
  if (!/^[0-9a-f:]+$/.test(candidate) || !candidate.includes(':')) return null;
  const doubleColons = (candidate.match(/::/g) || []).length;
  if (doubleColons > 1 || candidate.includes(':::')) return null;
  const groups = candidate.split(':').filter(Boolean);
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  if (doubleColons === 0 && groups.length !== 8) return null;
  if (doubleColons === 1 && (groups.length === 0 || groups.length > 7)) return null;
  if (
    candidate === '::1' ||
    candidate === '::' ||
    candidate.startsWith('fe80:') ||
    candidate.startsWith('fc') ||
    candidate.startsWith('fd')
  ) {
    return null;
  }
  return candidate;
}

/**
 * Strictly validates a SHA-256 hash (64 lowercase hexadecimal characters only).
 */
export function validateStrictSha256(raw: string | undefined | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const candidate = raw.trim().toLowerCase();
  if (!STRICT_SHA256_REGEX.test(candidate)) return null;
  return candidate;
}

export interface SubjectValidationResult {
  safeSubject: string | null;
  hadUnsafeCharacters: boolean;
}

/**
 * Strictly sanitizes an email Subject for use inside a PowerShell search template.
 * Allows ONLY ASCII alphanumerics, spaces, underscores, hyphens, and dots ([a-zA-Z0-9 _.-]).
 * Any quotes, semicolons, pipes, backticks, $, parens, newlines, or command operators are stripped.
 * If the subject contained PowerShell injection metacharacters, flags `hadUnsafeCharacters = true`
 * and rejects the subject term entirely rather than risking partial injection fragments.
 */
export function validateStrictSubject(raw: string | undefined | null): SubjectValidationResult {
  if (!raw || typeof raw !== 'string') {
    return { safeSubject: null, hadUnsafeCharacters: false };
  }

  const trimmed = raw.trim();
  if (!trimmed) {
    return { safeSubject: null, hadUnsafeCharacters: false };
  }

  // If the raw subject contains any PowerShell command/quote/subexpression metacharacters,
  // reject the subject term completely so attacker-controlled payloads never enter templates.
  if (DANGEROUS_PS_CHARS_REGEX.test(trimmed)) {
    return { safeSubject: null, hadUnsafeCharacters: true };
  }

  const cleaned = trimmed
    .replace(/[^a-zA-Z0-9 _.-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 60);

  if (cleaned.length < 3) {
    return { safeSubject: null, hadUnsafeCharacters: cleaned !== trimmed };
  }

  return {
    safeSubject: cleaned,
    hadUnsafeCharacters: cleaned !== trimmed,
  };
}

function validateTechniqueId(raw: string | undefined): string {
  if (raw && STRICT_TECHNIQUE_REGEX.test(raw.trim())) {
    return raw.trim();
  }
  return 'T1566';
}

/**
 * Final defense-in-depth assertion verifying that a generated PowerShell template
 * contains NO subexpressions $(...), backticks, semicolons, command chaining,
 * or raw control characters.
 */
export function assertSafePowerShellTemplate(template: string): string {
  const forbiddenPatterns: Array<[RegExp, string]> = [
    [/\$\(/, 'PowerShell subexpression $()'],
    [/`/, 'PowerShell backtick escape'],
    [/;/, 'command separator semicolon'],
    [/&&|\|\|/, 'shell chaining operator'],
    [/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/, 'ASCII control characters'],
  ];

  for (const [pattern, label] of forbiddenPatterns) {
    if (pattern.test(template)) {
      throw new Error(`Unsafe remediation template rejected: detected ${label}.`);
    }
  }
  return template;
}

export interface DeterministicTemplateBundle {
  phase: RemediationPhase;
  simulationCommand: string;
  commandOrRule: string;
  requiresAnalystReview: true;
  supportsWhatIf: boolean;
  validationNotice?: string;
}

/**
 * Deterministically builds backend-only, analyst-reviewed Exchange Online / Microsoft Graph
 * remediation & simulation templates from strictly validated forensic indicators.
 * NEVER accepts or executes raw Gemini-generated shell commands.
 */
export function buildDeterministicRemediationTemplates(params: {
  verdict: VerdictType;
  mitreTechniqueId?: string;
  localPre: LocalPreExtractionSummary;
  orgContext: OrganizationContext;
  dateStamp?: string;
}): Map<RemediationPhase, DeterministicTemplateBundle> {
  const templates = new Map<RemediationPhase, DeterministicTemplateBundle>();

  if (params.verdict !== 'MALICIOUS' && params.verdict !== 'SUSPICIOUS_BEC') {
    return templates;
  }

  const dateStamp = (params.dateStamp ?? new Date().toISOString().slice(0, 10)).replace(
    /[^0-9]/g,
    ''
  );
  const safeTechnique = validateTechniqueId(params.mitreTechniqueId);

  const rawFromHeader =
    params.localPre.fromAddress !== 'Not specified' ? params.localPre.fromAddress : '';
  const rawReplyToHeader =
    params.localPre.replyToAddress !== 'Not specified' ? params.localPre.replyToAddress : '';

  const validFromEmail = validateStrictEmail(rawFromHeader);
  const validReplyToEmail = validateStrictEmail(rawReplyToHeader);
  const fromRejected = Boolean(rawFromHeader) && !validFromEmail;
  const replyToRejected = Boolean(rawReplyToHeader) && !validReplyToEmail;

  const subjectCheck = validateStrictSubject(params.localPre.subject);
  const validCompanyDomain =
    validateStrictDomain(params.orgContext.companyDomain) ?? 'example.com';

  const validatedDomains = Array.from(
    new Set(
      params.localPre.rawDomains
        .map((d) => validateStrictDomain(d))
        .filter((d): d is string => Boolean(d))
        .filter((d) => d !== validCompanyDomain && !d.endsWith(`.${validCompanyDomain}`))
    )
  ).slice(0, 5);

  const rawIpCandidates = [
    ...(params.localPre.rawIps ?? []),
    ...(params.localPre.rawIpv6s ?? []),
  ];
  const validatedIps = Array.from(
    new Set(
      rawIpCandidates
        .map((ip) => validateStrictIpv4(ip) ?? validateStrictIpv6(ip))
        .filter((ip): ip is string => Boolean(ip))
    )
  ).slice(0, 5);
  const ipRejected = rawIpCandidates.some(
    (ip) => ip && !validateStrictIpv4(ip) && !validateStrictIpv6(ip) && DANGEROUS_PS_CHARS_REGEX.test(ip)
  );

  const rawHashCandidates = Array.from(
    new Set([
      ...(params.localPre.rawHashes ?? []),
      ...(params.localPre.attachments ?? []).map((a) => a.sha256),
    ])
  );
  const validatedHashes = Array.from(
    new Set(
      rawHashCandidates
        .map((h) => validateStrictSha256(h))
        .filter((h): h is string => Boolean(h))
    )
  ).slice(0, 5);
  const hashRejected = rawHashCandidates.some(
    (h) => h && !validateStrictSha256(h) && DANGEROUS_PS_CHARS_REGEX.test(h)
  );

  const rejectedNotes: string[] = [];
  if (subjectCheck.hadUnsafeCharacters) {
    rejectedNotes.push(
      'Email Subject contained unsafe PowerShell/shell metacharacters and was excluded from generated templates.'
    );
  }
  if (fromRejected) {
    rejectedNotes.push(
      'Sender From address failed strict RFC/character validation and was excluded from generated templates.'
    );
  }
  if (replyToRejected) {
    rejectedNotes.push(
      'Reply-To address failed strict RFC/character validation and was excluded from generated templates.'
    );
  }
  if (ipRejected) {
    rejectedNotes.push(
      'One or more IP indicators failed strict IPv4/IPv6 allowlist validation and were excluded from generated templates.'
    );
  }
  if (hashRejected) {
    rejectedNotes.push(
      'One or more hash indicators failed strict SHA-256 hex allowlist validation and were excluded from generated templates.'
    );
  }
  const validationNotice = rejectedNotes.length > 0 ? rejectedNotes.join(' ') : undefined;

  if (params.verdict === 'MALICIOUS') {
    // 1. CONTAIN: Compliance Search Preview (Simulation) vs Reviewed SoftDelete Purge
    const queryClauses: string[] = [];
    if (subjectCheck.safeSubject) {
      queryClauses.push(`Subject:"${subjectCheck.safeSubject}"`);
    }
    if (validFromEmail) {
      queryClauses.push(`From:"${validFromEmail}"`);
    }

    const searchName = `PhishTriage_${dateStamp}`;
    const kqlQuery =
      queryClauses.length > 0
        ? `(${queryClauses.join(' OR ')})`
        : 'From:"<ENTER_VERIFIED_SENDER_ADDRESS>"';

    const simulationSearch = assertSafePowerShellTemplate(
      [
        '# STEP 1 (SAFE SIMULATION / PREVIEW) — Read-only search, does NOT delete mail',
        `New-ComplianceSearch -Name '${searchName}' -ExchangeLocation All -ContentMatchQuery '${kqlQuery}'`,
        `Start-ComplianceSearch -Identity '${searchName}'`,
        `Get-ComplianceSearch -Identity '${searchName}' | Format-List Name,Status,Items,Size`,
        `New-ComplianceSearchAction -SearchName '${searchName}' -Preview`,
      ].join('\n')
    );

    const reviewedPurge = assertSafePowerShellTemplate(
      [
        '# ANALYST REVIEW REQUIRED — Run Step 1 Preview first and confirm matched item count before purging',
        `New-ComplianceSearchAction -SearchName '${searchName}' -Purge -PurgeType SoftDelete -Confirm:$true`,
      ].join('\n')
    );

    templates.set('CONTAIN', {
      phase: 'CONTAIN',
      simulationCommand: simulationSearch,
      commandOrRule: reviewedPurge,
      requiresAnalystReview: true,
      supportsWhatIf: true,
      validationNotice,
    });

    // 2. ERADICATE: Tenant Allow/Block List (Sender/Domain, FileHash SHA-256, and IP) with native -WhatIf simulation
    const blockEntries =
      validatedDomains.length > 0
        ? validatedDomains
        : validFromEmail
          ? [validFromEmail]
          : [];

    if (blockEntries.length > 0 || validatedHashes.length > 0 || validatedIps.length > 0) {
      const simLines: string[] = [
        '# STEP 1 (SAFE -WhatIf SIMULATION) — Validates tenant block entries without modifying policy',
      ];
      const liveLines: string[] = [
        '# ANALYST REVIEW REQUIRED — Verify all indicators are non-legitimate before confirming',
      ];

      if (blockEntries.length > 0) {
        const formattedEntries = blockEntries.map((entry) => `'${entry}'`).join(',');
        simLines.push(
          `New-TenantAllowBlockListItems -ListType Sender -Block -Entries ${formattedEntries} -Notes 'Confirmed phishing (${safeTechnique})' -WhatIf`
        );
        liveLines.push(
          `New-TenantAllowBlockListItems -ListType Sender -Block -Entries ${formattedEntries} -Notes 'Confirmed phishing (${safeTechnique})' -Confirm:$true`
        );
      }

      if (validatedHashes.length > 0) {
        const formattedHashes = validatedHashes.map((h) => `'${h}'`).join(',');
        simLines.push(
          `New-TenantAllowBlockListItems -ListType FileHash -Block -Entries ${formattedHashes} -Notes 'Phishing attachment SHA-256 (${safeTechnique})' -WhatIf`
        );
        liveLines.push(
          `New-TenantAllowBlockListItems -ListType FileHash -Block -Entries ${formattedHashes} -Notes 'Phishing attachment SHA-256 (${safeTechnique})' -Confirm:$true`
        );
      }

      if (validatedIps.length > 0) {
        const formattedIps = validatedIps.map((ip) => `'${ip}'`).join(',');
        simLines.push(
          `Set-HostedConnectionFilterPolicy -Identity Default -IPBlockList @{Add=${formattedIps}} -WhatIf`
        );
        liveLines.push(
          `Set-HostedConnectionFilterPolicy -Identity Default -IPBlockList @{Add=${formattedIps}} -Confirm:$true`
        );
      }

      const simBlock = assertSafePowerShellTemplate(simLines.join('\n'));
      const liveBlock = assertSafePowerShellTemplate(liveLines.join('\n'));

      templates.set('ERADICATE', {
        phase: 'ERADICATE',
        simulationCommand: simBlock,
        commandOrRule: liveBlock,
        requiresAnalystReview: true,
        supportsWhatIf: true,
        validationNotice,
      });
    }

    // 3. RECOVER: Read-only mailbox rule inspection & -WhatIf session revocation
    const simRecover = assertSafePowerShellTemplate(
      [
        '# STEP 1 (SAFE READ-ONLY AUDIT & -WhatIf SIMULATION) — Replace placeholder UPN before running',
        `Get-InboxRule -Mailbox 'impacted_user@${validCompanyDomain}' | Where-Object { $_.ForwardTo -or $_.RedirectTo -or $_.DeleteMessage }`,
        `Revoke-MgUserSignInSession -UserId 'impacted_user@${validCompanyDomain}' -WhatIf`,
      ].join('\n')
    );
    const liveRecover = assertSafePowerShellTemplate(
      [
        '# ANALYST REVIEW REQUIRED — Replace placeholder UPN with confirmed impacted employee before confirming',
        `Revoke-MgUserSignInSession -UserId 'impacted_user@${validCompanyDomain}' -Confirm:$true`,
      ].join('\n')
    );

    templates.set('RECOVER', {
      phase: 'RECOVER',
      simulationCommand: simRecover,
      commandOrRule: liveRecover,
      requiresAnalystReview: true,
      supportsWhatIf: true,
    });
  } else if (params.verdict === 'SUSPICIOUS_BEC') {
    const becEntries = Array.from(
      new Set([validFromEmail, validReplyToEmail].filter((e): e is string => Boolean(e)))
    );

    if (becEntries.length > 0) {
      const formattedEntries = becEntries.map((entry) => `'${entry}'`).join(',');
      const simBecBlock = assertSafePowerShellTemplate(
        [
          '# STEP 1 (SAFE -WhatIf SIMULATION) — Preview BEC sender block without modifying tenant policy',
          `New-TenantAllowBlockListItems -ListType Sender -Block -Entries ${formattedEntries} -Notes 'Suspected BEC impersonation (${safeTechnique})' -WhatIf`,
        ].join('\n')
      );
      const liveBecBlock = assertSafePowerShellTemplate(
        [
          '# ANALYST REVIEW REQUIRED — Confirm impersonation out-of-band before blocking sender',
          `New-TenantAllowBlockListItems -ListType Sender -Block -Entries ${formattedEntries} -Notes 'Suspected BEC impersonation (${safeTechnique})' -Confirm:$true`,
        ].join('\n')
      );

      templates.set('CONTAIN', {
        phase: 'CONTAIN',
        simulationCommand: simBecBlock,
        commandOrRule: liveBecBlock,
        requiresAnalystReview: true,
        supportsWhatIf: true,
        validationNotice,
      });
    } else if (validationNotice) {
      // Surface validation warning even when all sender addresses failed strict validation
      const placeholderSim = assertSafePowerShellTemplate(
        [
          '# STEP 1 (SAFE -WhatIf SIMULATION) — Sender header failed strict validation, enter verified address manually',
          "New-TenantAllowBlockListItems -ListType Sender -Block -Entries 'ENTER_VERIFIED_SENDER@example.com' -Notes 'Suspected BEC impersonation' -WhatIf",
        ].join('\n')
      );
      const placeholderLive = assertSafePowerShellTemplate(
        [
          '# ANALYST REVIEW REQUIRED — Enter verified sender address manually before confirming',
          "New-TenantAllowBlockListItems -ListType Sender -Block -Entries 'ENTER_VERIFIED_SENDER@example.com' -Notes 'Suspected BEC impersonation' -Confirm:$true",
        ].join('\n')
      );
      templates.set('CONTAIN', {
        phase: 'CONTAIN',
        simulationCommand: placeholderSim,
        commandOrRule: placeholderLive,
        requiresAnalystReview: true,
        supportsWhatIf: true,
        validationNotice,
      });
    }
  }

  return templates;
}

/**
 * Strips any untrusted / AI-generated shell commands from playbook steps and attaches
 * strictly validated, deterministic backend containment & simulation templates.
 */
export function attachDeterministicRemediationTemplates(params: {
  steps: RemediationStep[];
  verdict: VerdictType;
  mitreTechniqueId?: string;
  localPre: LocalPreExtractionSummary;
  orgContext: OrganizationContext;
  dateStamp?: string;
}): RemediationStep[] {
  const templates = buildDeterministicRemediationTemplates({
    verdict: params.verdict,
    mitreTechniqueId: params.mitreTechniqueId,
    localPre: params.localPre,
    orgContext: params.orgContext,
    dateStamp: params.dateStamp,
  });

  const attachedPhases = new Set<RemediationPhase>();

  return params.steps.map((step) => {
    // NEVER preserve raw Gemini-generated or untrusted commandOrRule strings
    const cleanStep: RemediationStep = {
      phase: step.phase,
      title: step.title,
      action: step.action,
      owner: step.owner,
    };

    const template = templates.get(step.phase);
    if (template && !attachedPhases.has(step.phase)) {
      attachedPhases.add(step.phase);
      return {
        ...cleanStep,
        simulationCommand: template.simulationCommand,
        commandOrRule: template.commandOrRule,
        requiresAnalystReview: template.requiresAnalystReview,
        supportsWhatIf: template.supportsWhatIf,
        validationNotice: template.validationNotice,
      };
    }

    return cleanStep;
  });
}
