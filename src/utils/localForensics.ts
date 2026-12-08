import type {
  AnalysisMode,
  AttachmentMetadata,
  AuthCheckStatus,
  DmarcPolicy,
  ExtractedIoC,
  IncidentPriority,
  MitreAttackRef,
  OrganizationContext,
  QuotaExhaustedReason,
  RemediationStep,
  ReportSeverity,
  TriageReport,
  VerdictType,
} from '../types/triage.ts';
import {
  defangIoCValue,
  defangNarrativeText,
  sanitizeAndScanPromptInjection,
  type PromptInjectionExtraInputs,
} from './defang.ts';
import { parseEmlFileContent, sha256String } from './emlParser.ts';
import { buildDeterministicSiemQueries } from './siemQueries.ts';

const KNOWN_THIRD_PARTY_ESPS = [
  'sendgrid.net',
  'sendgrid.info',
  'hubspotemail.net',
  'hs-send.com',
  'mailgun.org',
  'amazonses.com',
  'salesforce.com',
  'postmarkapp.com',
  'mandrillapp.com',
  'sparkpostmail.com',
  'mktomail.com',
  'mailchimp.com',
  'mcsv.net',
  'rsgsv.net',
  'zendesk.com',
  'intercom-mail.com',
];

const FREE_WEBMAIL_DOMAINS = new Set([
  'gmail.com',
  'googlemail.com',
  'yahoo.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'protonmail.com',
  'proton.me',
  'icloud.com',
  'aol.com',
  'yandex.com',
  'mail.com',
  'gmx.com',
]);

const SUSPICIOUS_TLDS = new Set([
  'support',
  'xyz',
  'top',
  'click',
  'zip',
  'mov',
  'icu',
  'ru',
  'cn',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'vip',
  'work',
  'online',
  'site',
  'live',
  'loan',
  'buzz',
]);

const HIGH_RISK_ATTACHMENT_EXTS = new Set([
  'exe',
  'scr',
  'bat',
  'cmd',
  'ps1',
  'vbs',
  'vbe',
  'js',
  'jse',
  'wsf',
  'hta',
  'lnk',
  'iso',
  'img',
  'vhd',
  'msi',
  'dll',
  'docm',
  'xlsm',
  'pptm',
  'html',
  'htm',
  'svg',
  'one',
]);

export interface LocalPreExtractionSummary {
  subject: string;
  fromAddress: string;
  toAddress: string;
  ccAddress: string;
  replyToAddress: string;
  returnPath: string;
  dateHeader: string;
  messageId: string;
  receivedChain: string[];
  spf: AuthCheckStatus;
  dkim: AuthCheckStatus;
  dmarc: AuthCheckStatus;
  dmarcPolicy: DmarcPolicy;
  spfAligned: boolean;
  dkimAligned: boolean;
  dkimSigningDomain: string;
  dkimHeaderPresent: boolean;
  dkimVerificationNote: string;
  originatingIp: string;
  rawUrls: string[];
  rawDomains: string[];
  rawIps: string[];
  rawIpv6s: string[];
  rawHashes: string[];
  attachments: AttachmentMetadata[];
  bodySha256: string;
  promptInjectionDetected: boolean;
  promptInjectionReasons: string[];
  vipImpersonated: string | null;
  thirdPartyEspDetected: string | null;
  ruleHits: string[];
  hasNonSpfThreatSignals: boolean;
}

function parseHeadersMap(rawHeaders: string): {
  single: Record<string, string>;
  receivedLines: string[];
  authResultsLines: string[];
  dkimSignatureLines: string[];
} {
  const unfolded = rawHeaders.replace(/\r?\n[ \t]+/g, ' ');
  const single: Record<string, string> = {};
  const receivedLines: string[] = [];
  const authResultsLines: string[] = [];
  const dkimSignatureLines: string[] = [];

  for (const line of unfolded.split(/\r?\n/)) {
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();

    if (key === 'received') {
      receivedLines.push(val);
    }
    if (key === 'authentication-results' || key === 'arc-authentication-results') {
      authResultsLines.push(val);
    }
    if (key === 'dkim-signature') {
      dkimSignatureLines.push(val);
    }
    if (!single[key]) {
      single[key] = val;
    }
  }

  return { single, receivedLines, authResultsLines, dkimSignatureLines };
}

function extractEmailAddress(headerVal: string): string {
  if (!headerVal) return '';
  const angleMatch = headerVal.match(
    /<([a-zA-Z0-9._+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})>/
  );
  if (angleMatch?.[1]) return angleMatch[1].trim().toLowerCase();
  const bareMatch = headerVal.match(
    /\b([a-zA-Z0-9._+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/
  );
  return bareMatch?.[1] ? bareMatch[1].trim().toLowerCase() : '';
}

function extractDomainFromEmail(email: string): string {
  const idx = email.lastIndexOf('@');
  return idx > -1 ? email.slice(idx + 1).toLowerCase().replace(/[^a-z0-9.-]/g, '') : '';
}

/**
 * Extracts organizational domain (eTLD+1 approximation) for DMARC relaxed alignment checks.
 */
function getOrganizationalDomain(domain: string): string {
  const clean = domain.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const twoPartTlds = new Set(['co.uk', 'org.uk', 'com.au', 'co.jp', 'com.br', 'co.in', 'com.sg']);
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (twoPartTlds.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function domainsAlignRelaxed(domainA: string, domainB: string): boolean {
  if (!domainA || !domainB) return false;
  return getOrganizationalDomain(domainA) === getOrganizationalDomain(domainB);
}

/**
 * Explicitly parses SPF, DKIM, and DMARC status tokens from Authentication-Results / Received-SPF,
 * preserving TEMPERROR and PERMERROR without collapsing them.
 */
function parseAuthMechanism(
  authText: string,
  receivedSpf: string,
  mechanism: 'spf' | 'dkim' | 'dmarc'
): AuthCheckStatus {
  const regex = new RegExp(
    `\\b${mechanism}\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror|hardfail)`,
    'i'
  );
  const match = authText.match(regex);
  let raw = match?.[1]?.toLowerCase() || '';

  if (!raw && mechanism === 'spf' && receivedSpf) {
    const spfLead = receivedSpf
      .trim()
      .match(/^(pass|fail|softfail|neutral|none|temperror|permerror)/i);
    if (spfLead?.[1]) raw = spfLead[1].toLowerCase();
  }

  switch (raw) {
    case 'pass':
      return 'PASS';
    case 'fail':
    case 'hardfail':
      return 'FAIL';
    case 'softfail':
      return 'SOFTFAIL';
    case 'neutral':
      return 'NEUTRAL';
    case 'none':
      return 'NONE';
    case 'temperror':
      return 'TEMPERROR';
    case 'permerror':
      return 'PERMERROR';
    default:
      return 'UNKNOWN';
  }
}

function parseDmarcPolicy(authText: string): DmarcPolicy {
  // Matches policy tokens such as "policy.published-domain-policy=reject", "(p=quarantine ...)", or "p=none"
  const explicitPolicy = authText.match(
    /\bdmarc\s*=[^;]*?(?:\bp\s*=|policy\.[^=\s;]+?=)\s*(none|quarantine|reject)\b/i
  );
  const fallbackPolicy = explicitPolicy ?? authText.match(/\(\s*p\s*=\s*(none|quarantine|reject)\b/i);
  const raw = fallbackPolicy?.[1]?.toLowerCase();
  if (raw === 'none' || raw === 'quarantine' || raw === 'reject') {
    return raw;
  }
  return 'unknown';
}

function extractDkimSigningDomain(authText: string, dkimSignatureLines: string[]): string {
  const fromAuth = authText.match(/\bdkim\s*=[^;]*?\bheader\.d\s*=\s*([a-z0-9.-]+\.[a-z]{2,})/i);
  if (fromAuth?.[1]) {
    return fromAuth[1].trim().toLowerCase();
  }
  for (const sig of dkimSignatureLines) {
    const dMatch = sig.match(/(?:^|[;\s])d\s*=\s*([a-z0-9.-]+\.[a-z]{2,})/i);
    if (dMatch?.[1]) {
      return dMatch[1].trim().toLowerCase();
    }
  }
  return '';
}

function extractSpfMailFromDomain(authText: string, receivedSpf: string, returnPathDomain: string): string {
  const fromAuth = authText.match(
    /\bspf\s*=[^;]*?\bsmtp\.mailfrom\s*=\s*(?:[^@\s;]+@)?([a-z0-9.-]+\.[a-z]{2,})/i
  );
  if (fromAuth?.[1]) return fromAuth[1].trim().toLowerCase();

  const fromRecSpf = receivedSpf.match(
    /\b(?:envelope-from|smtp\.mailfrom)\s*=\s*(?:[^@\s;]+@)?([a-z0-9.-]+\.[a-z]{2,})/i
  );
  if (fromRecSpf?.[1]) return fromRecSpf[1].trim().toLowerCase();

  return returnPathDomain;
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

function isPrivateOrReservedIpv6(ip: string): boolean {
  const lower = ip.trim().toLowerCase();
  if (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fe80:') ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('::ffff:127.') ||
    lower.startsWith('::ffff:10.') ||
    lower.startsWith('::ffff:192.168.')
  ) {
    return true;
  }
  return false;
}

function extractOriginatingIps(
  single: Record<string, string>,
  receivedLines: string[]
): { primaryIp: string; ipv4s: string[]; ipv6s: string[] } {
  const ipv4Regex =
    /\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b/g;
  const ipv6Regex = /\b([0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})\b/g;

  const candidates: string[] = [];
  if (single['x-originating-ip']) candidates.push(single['x-originating-ip']);
  if (single['received-spf']) candidates.push(single['received-spf']);
  for (let i = receivedLines.length - 1; i >= 0; i -= 1) {
    candidates.push(receivedLines[i]);
  }

  const ipv4Set = new Set<string>();
  const ipv6Set = new Set<string>();

  for (const text of candidates) {
    for (const ip of text.match(ipv4Regex) || []) {
      if (!isPrivateOrReservedIpv4(ip)) {
        ipv4Set.add(ip);
      }
    }
    for (const ip6 of text.match(ipv6Regex) || []) {
      // Avoid matching HH:MM:SS timestamps
      if (/^\d{1,2}:\d{2}:\d{2}$/.test(ip6)) continue;
      const doubleColons = (ip6.match(/::/g) || []).length;
      if (doubleColons > 1) continue;
      const groups = ip6.split(':').filter(Boolean);
      if (!groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) continue;
      if (doubleColons === 0 && groups.length !== 8) continue;
      if (doubleColons === 1 && (groups.length < 2 || groups.length > 7)) continue;
      if (!isPrivateOrReservedIpv6(ip6)) {
        ipv6Set.add(ip6.toLowerCase());
      }
    }
  }

  const ipv4s = Array.from(ipv4Set);
  const ipv6s = Array.from(ipv6Set);
  const primaryIp = ipv4s[0] || ipv6s[0] || '';
  return { primaryIp, ipv4s, ipv6s };
}

function extractRawUrlsAndRedirects(text: string): string[] {
  const found = new Set<string>();
  const urlRegex = /\bhttps?:\/\/[^\s"'<>()[\]]+/gi;
  const matches = text.match(urlRegex) || [];

  for (const raw of matches) {
    const cleaned = raw.replace(/[.,;!?)]+$/, '');
    if (cleaned.length < 10) continue;
    found.add(cleaned);

    // Passive URL query inspection ONLY — never make live HTTP requests
    try {
      const parsed = new URL(cleaned);
      for (const [, val] of parsed.searchParams.entries()) {
        if (/^https?:\/\//i.test(val)) {
          found.add(val.replace(/[.,;!?)]+$/, ''));
        }
      }
    } catch {
      // Ignore malformed URLs
    }
  }

  return Array.from(found).slice(0, 25);
}

function extractFileHashes(text: string, attachments: AttachmentMetadata[]): string[] {
  const hashes = new Set<string>();
  for (const att of attachments) {
    if (att.sha256) hashes.add(att.sha256.toLowerCase());
  }
  const sha256 = text.match(/\b[a-fA-F0-9]{64}\b/g) || [];
  const md5 = text.match(/\b[a-fA-F0-9]{32}\b/g) || [];
  for (const h of [...sha256, ...md5]) {
    hashes.add(h.toLowerCase());
  }
  return Array.from(hashes).slice(0, 15);
}

function findThirdPartyEsp(domain: string): string | null {
  if (!domain) return null;
  const lower = domain.toLowerCase();
  for (const esp of KNOWN_THIRD_PARTY_ESPS) {
    if (lower === esp || lower.endsWith(`.${esp}`)) {
      return esp;
    }
  }
  return null;
}

function isSameOrSubdomain(domain: string, root: string): boolean {
  if (!domain || !root) return false;
  const d = domain.toLowerCase();
  const r = root.toLowerCase();
  return d === r || d.endsWith(`.${r}`);
}

function extractBrandRoot(companyDomain: string): string {
  const cleaned = companyDomain.trim().toLowerCase().replace(/^www\./, '');
  const firstLabel = cleaned.split('.')[0] || '';
  return firstLabel.length >= 4 ? firstLabel : '';
}

function getFileExtension(filename: string): string {
  const idx = filename.lastIndexOf('.');
  return idx > -1 ? filename.slice(idx + 1).trim().toLowerCase() : '';
}

function hasHighRiskAttachment(attachments: AttachmentMetadata[]): boolean {
  return attachments.some((a) => {
    const ext = getFileExtension(a.filename);
    const hasDoubleExt = /\.[a-z0-9]{2,4}\.(?:exe|scr|js|vbs|ps1|bat|cmd|lnk|hta|iso)$/i.test(
      a.filename
    );
    return HIGH_RISK_ATTACHMENT_EXTS.has(ext) || hasDoubleExt;
  });
}

function extractInlineAttachmentMetadataFromText(body: string): AttachmentMetadata[] {
  const results: AttachmentMetadata[] = [];
  const lineRegex =
    /Attachment:\s*([^\n|]+?)\s*\|\s*Type:\s*([^\n|]+?)\s*\|\s*Size:\s*(\d+)\s*bytes\s*\|\s*SHA-256:\s*([a-f0-9]{64})/gi;
  let match: RegExpExecArray | null;
  while ((match = lineRegex.exec(body)) !== null) {
    results.push({
      filename: match[1].trim(),
      contentType: match[2].trim().toLowerCase(),
      disposition: 'attachment',
      sizeBytes: Number(match[3]) || 0,
      sha256: match[4].toLowerCase(),
    });
  }
  return results;
}

/**
 * Runs zero-API-cost, zero-network deterministic email parsing, header/auth forensics,
 * MIME attachment hashing, URL/domain/IP extraction, and prompt-injection scanning.
 */
export function runLocalPreExtraction(
  headers: string,
  body: string,
  orgContext: OrganizationContext,
  extra?: PromptInjectionExtraInputs
): LocalPreExtractionSummary {
  // If raw .eml content (headers + MIME boundary) was pasted directly, parse attachments passively too
  let effectiveHeaders = headers || '';
  let effectiveBody = body || '';
  let attachments: AttachmentMetadata[] = [];

  if (/^content-type:\s*multipart\//im.test(effectiveHeaders) && effectiveBody) {
    const parsedEml = parseEmlFileContent(`${effectiveHeaders}\n\n${effectiveBody}`);
    attachments = parsedEml.attachments;
  } else if (!effectiveHeaders.trim() && /^(?:from|received|return-path):/im.test(effectiveBody)) {
    const parsedEml = parseEmlFileContent(effectiveBody);
    effectiveHeaders = parsedEml.headers;
    effectiveBody = parsedEml.body;
    attachments = parsedEml.attachments;
  }

  if (attachments.length === 0 && effectiveBody.includes('EXTRACTED ATTACHMENT METADATA')) {
    attachments = extractInlineAttachmentMetadataFromText(effectiveBody);
  }

  const { single, receivedLines, authResultsLines, dkimSignatureLines } =
    parseHeadersMap(effectiveHeaders);
  const combinedAuth = authResultsLines.join(' ; ');
  const receivedSpf = single['received-spf'] || '';

  const subject = single['subject'] || '';
  const fromHeader = single['from'] || '';
  const toHeader = single['to'] || '';
  const ccHeader = single['cc'] || '';
  const replyToHeader = single['reply-to'] || '';
  const returnPathHeader = single['return-path'] || '';
  const dateHeader = single['date'] || '';
  const messageId = single['message-id'] || '';

  const fromEmail = extractEmailAddress(fromHeader);
  const replyToEmail = extractEmailAddress(replyToHeader);
  const returnPathEmail = extractEmailAddress(returnPathHeader);

  const fromDomain = extractDomainFromEmail(fromEmail);
  const replyToDomain = extractDomainFromEmail(replyToEmail);
  const returnPathDomain = extractDomainFromEmail(returnPathEmail);

  const spf = parseAuthMechanism(combinedAuth, receivedSpf, 'spf');
  const dkim = parseAuthMechanism(combinedAuth, receivedSpf, 'dkim');
  const dmarc = parseAuthMechanism(combinedAuth, receivedSpf, 'dmarc');
  const dmarcPolicy = parseDmarcPolicy(combinedAuth);

  const dkimSigningDomain = extractDkimSigningDomain(combinedAuth, dkimSignatureLines);
  const spfDomain = extractSpfMailFromDomain(combinedAuth, receivedSpf, returnPathDomain);
  const spfAligned = Boolean(
    spf === 'PASS' && fromDomain && spfDomain && domainsAlignRelaxed(fromDomain, spfDomain)
  );
  const dkimAligned = Boolean(
    dkim === 'PASS' &&
      fromDomain &&
      dkimSigningDomain &&
      domainsAlignRelaxed(fromDomain, dkimSigningDomain)
  );

  // CRITICAL FORENSIC INVARIANT: Never claim cryptographic DKIM verification from header strings alone
  const dkimHeaderPresent = dkimSignatureLines.length > 0;
  let dkimVerificationNote: string;
  if (dkim !== 'UNKNOWN') {
    dkimVerificationNote = `Header-reported only (Authentication-Results reported dkim=${dkim.toLowerCase()}${dkimSigningDomain ? `, d=${dkimSigningDomain}` : ''}). Cryptographic RSA/Ed25519 signature and DNS public-key verification were NOT performed locally.`;
  } else if (dkimHeaderPresent) {
    dkimVerificationNote = `DKIM-Signature header present (${dkimSigningDomain ? `d=${dkimSigningDomain}` : 'signing domain unspecified'}), but no Authentication-Results record was supplied; cryptographic verification was NOT performed locally.`;
  } else {
    dkimVerificationNote =
      'No DKIM-Signature or Authentication-Results DKIM status present in supplied headers.';
  }

  const { primaryIp: originatingIp, ipv4s, ipv6s } = extractOriginatingIps(single, receivedLines);

  const ocrText = extra?.ocrText ?? '';
  const qrStrings = extra?.decodedQrStrings ?? [];
  const allScanText = [effectiveHeaders, effectiveBody, ocrText, ...qrStrings].join('\n');

  const rawUrls = extractRawUrlsAndRedirects(allScanText);
  const rawHashes = extractFileHashes(allScanText, attachments);

  const domainSet = new Set<string>();
  const ipSet = new Set<string>(ipv4s);
  const ipv6Set = new Set<string>(ipv6s);

  for (const urlStr of rawUrls) {
    try {
      const u = new URL(urlStr);
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname)) {
        if (!isPrivateOrReservedIpv4(u.hostname)) ipSet.add(u.hostname);
      } else if (u.hostname.startsWith('[') && u.hostname.endsWith(']')) {
        const bare6 = u.hostname.slice(1, -1).toLowerCase();
        if (!isPrivateOrReservedIpv6(bare6)) ipv6Set.add(bare6);
      } else if (u.hostname) {
        domainSet.add(u.hostname.toLowerCase());
      }
    } catch {
      // Ignore invalid URL
    }
  }

  for (const dom of [fromDomain, replyToDomain, returnPathDomain]) {
    if (dom && !isSameOrSubdomain(dom, orgContext.companyDomain)) {
      domainSet.add(dom);
    }
  }

  const injectionScan = sanitizeAndScanPromptInjection(effectiveHeaders, effectiveBody, {
    ocrText,
    decodedQrStrings: qrStrings,
    attachmentFilenames: attachments.map((a) => a.filename),
  });
  const thirdPartyEspDetected = findThirdPartyEsp(returnPathDomain);

  // Check VIP Executive impersonation (INCLUDING possible compromised internal account under DMARC PASS!)
  const combinedLower = `${fromHeader}\n${subject}\n${effectiveBody}\n${ocrText}`.toLowerCase();
  const becLureCheck =
    /\b(gift\s*card|apple\s+gift|visa\s+gift|wire\s+transfer|bank\s+details|routing\s+number|direct\s+deposit|payroll\s+change|w-?2\s+form|quick\s+(confidential\s+)?favor|can'?t\s+take\s+phone\s+calls|reply\s+by\s+email\s+only|scratch\s+off|redemption\s+code|keep\s+this\s+confidential|reimbursement\s+voucher)\b/i.test(
      combinedLower
    );

  let vipImpersonated: string | null = null;
  for (const vip of orgContext.vipExecutives) {
    const nameLower = vip.name.trim().toLowerCase();
    if (nameLower.length >= 4 && combinedLower.includes(nameLower)) {
      const senderIsInternal =
        fromDomain && isSameOrSubdomain(fromDomain, orgContext.companyDomain) && dmarc === 'PASS';
      const replyToExternal =
        replyToDomain && !isSameOrSubdomain(replyToDomain, orgContext.companyDomain);
      // Flag external/unaligned VIP reference OR internal VIP with BEC financial/secrecy lure (compromised account check)
      if (!senderIsInternal || replyToExternal || becLureCheck) {
        vipImpersonated = `${vip.name} (${vip.title})`;
        break;
      }
    }
  }

  const ruleHits: string[] = [];
  let hasNonSpfThreatSignals = false;

  if (injectionScan.detected) {
    hasNonSpfThreatSignals = true;
    ruleHits.push('Prompt-injection evasion syntax detected');
  }
  if (dmarc === 'FAIL') {
    hasNonSpfThreatSignals = true;
    ruleHits.push(`DMARC=FAIL (policy p=${dmarcPolicy})`);
  }
  if (spf === 'FAIL' || spf === 'PERMERROR' || spf === 'TEMPERROR') {
    ruleHits.push(`SPF=${spf} (requires corroboration; not malicious in isolation)`);
  }
  if (replyToDomain && fromDomain && !isSameOrSubdomain(replyToDomain, fromDomain)) {
    hasNonSpfThreatSignals = true;
    ruleHits.push(`Reply-To domain mismatch (${fromDomain} vs ${replyToDomain})`);
  }
  if (vipImpersonated) {
    hasNonSpfThreatSignals = true;
    ruleHits.push(`VIP impersonation / BEC candidate: ${vipImpersonated}`);
  }
  if (hasHighRiskAttachment(attachments)) {
    hasNonSpfThreatSignals = true;
    ruleHits.push(
      `High-risk attachment detected: ${attachments.map((a) => a.filename).join(', ')}`
    );
  }

  const brandRoot = extractBrandRoot(orgContext.companyDomain);
  for (const dom of domainSet) {
    if (brandRoot && dom.includes(brandRoot) && !isSameOrSubdomain(dom, orgContext.companyDomain)) {
      hasNonSpfThreatSignals = true;
      ruleHits.push(`Lookalike / typosquatted domain referencing ${brandRoot}: ${dom}`);
    }
  }

  const credLureCheck =
    /\b(password\s+expir|verify\s+session|keep\s+same\s+password|mailbox\s+suspension|re-?validate.*credentials|sso|microsoft\s*365|office\s*365|okta\s+verify|vpn\s+token|account\s+suspended|urgent\s+login)\b/i.test(
      combinedLower
    );
  const openRedirectCheck = rawUrls.some((u) =>
    /[?&](redirect|url|next|target|return)=https?%3A|[?&](redirect|url|next|target|return)=https?:\/\//i.test(
      u
    )
  );
  const rawIpUrlCheck = rawUrls.some((u) => /^https?:\/\/\d{1,3}(\.\d{1,3}){3}/i.test(u));
  if (credLureCheck || becLureCheck || openRedirectCheck || rawIpUrlCheck) {
    hasNonSpfThreatSignals = true;
  }

  return {
    subject,
    fromAddress: fromHeader || 'Not specified',
    toAddress: toHeader || 'Not specified',
    ccAddress: ccHeader || 'Not specified',
    replyToAddress: replyToHeader || 'Not specified',
    returnPath: returnPathHeader || 'Not specified',
    dateHeader: dateHeader || 'Not specified',
    messageId: messageId || 'Not specified',
    receivedChain: receivedLines.slice(0, 12),
    spf,
    dkim,
    dmarc,
    dmarcPolicy,
    spfAligned,
    dkimAligned,
    dkimSigningDomain,
    dkimHeaderPresent,
    dkimVerificationNote,
    originatingIp,
    rawUrls,
    rawDomains: Array.from(domainSet),
    rawIps: Array.from(ipSet),
    rawIpv6s: Array.from(ipv6Set),
    rawHashes,
    attachments,
    bodySha256: effectiveBody ? sha256String(effectiveBody) : '',
    promptInjectionDetected: injectionScan.detected,
    promptInjectionReasons: injectionScan.reasons,
    vipImpersonated,
    thirdPartyEspDetected,
    ruleHits,
    hasNonSpfThreatSignals,
  };
}

function deriveSeverityAndPriority(verdict: VerdictType): {
  severity: ReportSeverity;
  priority: IncidentPriority;
} {
  switch (verdict) {
    case 'MALICIOUS':
      return { severity: 'CRITICAL', priority: 'P1' };
    case 'SUSPICIOUS_BEC':
      return { severity: 'HIGH', priority: 'P2' };
    case 'INCONCLUSIVE':
      return { severity: 'MEDIUM', priority: 'P3' };
    case 'SPAM':
      return { severity: 'LOW', priority: 'P4' };
    case 'BENIGN':
    default:
      return { severity: 'INFO', priority: 'P4' };
  }
}

/**
 * Generates a complete, deterministic rule-based TriageReport locally (zero Gemini API calls).
 * Enforces strict SOC forensic invariants:
 * - Never classifies as MALICIOUS solely due to SPF failure.
 * - Never treats DMARC PASS alone as proof of legitimacy (checks for account compromise / BEC).
 * - Never claims cryptographic DKIM verification from header strings alone.
 */
export function buildRuleBasedFallbackReport(params: {
  headers: string;
  body: string;
  fileName?: string;
  ocrText?: string;
  decodedQrStrings?: string[];
  hasScreenshot?: boolean;
  orgContext: OrganizationContext;
  quotaExhausted: QuotaExhaustedReason;
  quotaMessage: string;
  retryAfterSeconds?: number;
  analysisMode?: AnalysisMode;
}): TriageReport {
  const { headers, body, fileName, ocrText, decodedQrStrings, hasScreenshot, orgContext } = params;
  const pre = runLocalPreExtraction(headers, body, orgContext, { ocrText, decodedQrStrings });

  const fromEmail = extractEmailAddress(pre.fromAddress);
  const replyToEmail = extractEmailAddress(pre.replyToAddress);
  const returnPathEmail = extractEmailAddress(pre.returnPath);

  const fromDomain = extractDomainFromEmail(fromEmail);
  const replyToDomain = extractDomainFromEmail(replyToEmail);
  const returnPathDomain = extractDomainFromEmail(returnPathEmail);

  const combinedText = `${pre.subject}\n${body}\n${ocrText ?? ''}\n${(decodedQrStrings ?? []).join('\n')}`.toLowerCase();
  const brandRoot = extractBrandRoot(orgContext.companyDomain);

  let maliciousScore = 0;
  let becScore = 0;
  let spamScore = 0;
  let corroboratingMaliciousSignals = 0;

  const anomalies: string[] = [];
  const rationale: string[] = [];
  const evidenceReferences: string[] = [];
  const investigationGaps: string[] = [];
  const iocs: ExtractedIoC[] = [];
  const mitreTechniques: MitreAttackRef[] = [];

  // Record base evidence references deterministically
  if (fromEmail) {
    evidenceReferences.push(`Header From: ${fromEmail}`);
  }
  if (pre.messageId !== 'Not specified') {
    evidenceReferences.push(`Header Message-ID: ${pre.messageId}`);
  }
  evidenceReferences.push(
    `Auth Results (header-reported): SPF=${pre.spf}, DKIM=${pre.dkim}, DMARC=${pre.dmarc} (p=${pre.dmarcPolicy}, SPF-aligned=${pre.spfAligned}, DKIM-aligned=${pre.dkimAligned})`
  );
  if (pre.receivedChain.length > 0) {
    evidenceReferences.push(`Received Chain: ${pre.receivedChain.length} SMTP relay hop(s) parsed`);
  }

  // Always document passive analysis limitations transparently
  investigationGaps.push(pre.dkimVerificationNote);
  investigationGaps.push(
    'No live HTTP requests or active URL detonation were performed (SSRF prevention); inspect unfamiliar URLs via an isolated sandbox.'
  );

  // 1. Prompt injection evasion
  if (pre.promptInjectionDetected) {
    maliciousScore += 45;
    corroboratingMaliciousSignals += 1;
    anomalies.push(
      `Active prompt-injection evasion indicator detected: ${pre.promptInjectionReasons.join('; ')}`
    );
    evidenceReferences.push(`Prompt-injection finding: ${pre.promptInjectionReasons.join('; ')}`);
  }

  // 2. Authentication checks (SPF failure NEVER triggers MALICIOUS alone)
  if (pre.dmarc === 'FAIL') {
    maliciousScore += 30;
    corroboratingMaliciousSignals += 1;
    anomalies.push(
      `DMARC failed (policy p=${pre.dmarcPolicy}) for claimed sender domain (${fromDomain || 'unknown'}).`
    );
  }
  if (pre.spf === 'FAIL') {
    maliciousScore += 15;
    anomalies.push(
      `SPF returned FAIL for envelope sender (${returnPathDomain || fromDomain || 'unknown'}). Note: SPF failure alone can result from benign mail forwarding and is not classified malicious without corroborating indicators.`
    );
  } else if (pre.spf === 'SOFTFAIL') {
    maliciousScore += 8;
    anomalies.push('SPF returned SOFTFAIL.');
  } else if (pre.spf === 'TEMPERROR' || pre.spf === 'PERMERROR') {
    anomalies.push(`SPF returned ${pre.spf} (DNS lookup or record syntax error).`);
    investigationGaps.push(
      `SPF ${pre.spf} prevented definitive sender-IP authorization check; verify sender DNS SPF record manually.`
    );
  }
  if (pre.dkim === 'FAIL') {
    maliciousScore += 20;
    corroboratingMaliciousSignals += 1;
    anomalies.push('Authentication-Results reported DKIM=FAIL (signature or body hash mismatch).');
  }

  // 3. Header alignment & Third-Party ESP calibration
  let alignmentStatus: TriageReport['authForensics']['alignmentStatus'] = 'INCOMPLETE';
  let alignmentDetails = 'Insufficient SMTP headers supplied to verify full header alignment.';
  let thirdPartyMailerNote = '';

  if (fromDomain) {
    const replyMismatch = Boolean(replyToDomain && !isSameOrSubdomain(replyToDomain, fromDomain));
    const returnMismatch = Boolean(
      returnPathDomain && !isSameOrSubdomain(returnPathDomain, fromDomain)
    );

    if (replyMismatch) {
      alignmentStatus = 'MISMATCH';
      alignmentDetails = `From domain (${fromDomain}) does not match Reply-To domain (${replyToDomain}), indicating replies are redirected off-domain.`;
      anomalies.push(
        `Reply-To redirection mismatch: From ${fromDomain} vs Reply-To ${replyToDomain}.`
      );
      maliciousScore += 20;
      becScore += 25;
      corroboratingMaliciousSignals += 1;
    } else if (
      returnMismatch &&
      pre.thirdPartyEspDetected &&
      (pre.dkim === 'PASS' || pre.dmarc === 'PASS')
    ) {
      alignmentStatus = 'THIRD_PARTY_RELAY';
      alignmentDetails = `Return-Path routes through recognized third-party ESP (${pre.thirdPartyEspDetected}) while header-reported DKIM/DMARC pass for ${fromDomain}.`;
      thirdPartyMailerNote = `Recognized third-party email service provider (${pre.thirdPartyEspDetected}) detected in Return-Path with passing authentication; calibrated to avoid false-positive alerting.`;
    } else if (returnMismatch) {
      alignmentStatus = 'MISMATCH';
      alignmentDetails = `From domain (${fromDomain}) differs from Return-Path domain (${returnPathDomain}) without verified ESP alignment.`;
      anomalies.push(
        `Envelope Return-Path mismatch: From ${fromDomain} vs Return-Path ${returnPathDomain}.`
      );
      maliciousScore += 15;
    } else {
      alignmentStatus = 'ALIGNED';
      alignmentDetails = `From (${fromDomain}), Reply-To, and Return-Path headers are aligned (SPF aligned: ${pre.spfAligned}, DKIM aligned: ${pre.dkimAligned}).`;
    }
  }

  // 4. High-risk attachments (passive metadata + SHA-256 only)
  if (pre.attachments.length > 0) {
    for (const att of pre.attachments) {
      evidenceReferences.push(
        `Attachment: ${att.filename} (${att.contentType}, ${att.sizeBytes} bytes, SHA-256: ${att.sha256})`
      );
    }
    if (hasHighRiskAttachment(pre.attachments)) {
      maliciousScore += 40;
      corroboratingMaliciousSignals += 1;
      anomalies.push(
        `High-risk attachment file type detected (${pre.attachments.map((a) => a.filename).join(', ')}); attachment was hashed passively and never executed.`
      );
      mitreTechniques.push({
        techniqueId: 'T1566.001',
        techniqueName: 'Spearphishing Attachment',
        tactic: 'Initial Access',
      });
    }
  }

  // 5. Credential harvesting / phishing lure & URL inspection
  const credKeywords =
    /\b(password\s+expir|verify\s+session|keep\s+same\s+password|mailbox\s+suspension|re-?validate.*credentials|sso|microsoft\s*365|office\s*365|okta\s+verify|vpn\s+token|account\s+suspended|urgent\s+login)\b/i;
  const hasCredLure = credKeywords.test(combinedText);
  if (hasCredLure) {
    maliciousScore += 25;
    corroboratingMaliciousSignals += 1;
    anomalies.push('Urgent credential-verification or password-expiry lure detected in email body.');
  }

  const hasOpenRedirect = pre.rawUrls.some((u) =>
    /[?&](redirect|url|next|target|return)=https?%3A|[?&](redirect|url|next|target|return)=https?:\/\//i.test(
      u
    )
  );
  if (hasOpenRedirect) {
    maliciousScore += 25;
    corroboratingMaliciousSignals += 1;
    anomalies.push('Chained open-redirect parameter detected inside embedded URL.');
  }

  const hasRawIpUrl = pre.rawUrls.some((u) => /^https?:\/\/\d{1,3}(\.\d{1,3}){3}/i.test(u));
  if (hasRawIpUrl) {
    maliciousScore += 30;
    corroboratingMaliciousSignals += 1;
    anomalies.push('Direct raw-IP hyperlink detected in email body.');
  }

  const lookalikeDomains: string[] = [];
  for (const dom of pre.rawDomains) {
    const tld = dom.split('.').pop() || '';
    const isLookalike = Boolean(
      brandRoot && dom.includes(brandRoot) && !isSameOrSubdomain(dom, orgContext.companyDomain)
    );
    const isSuspiciousTld = SUSPICIOUS_TLDS.has(tld);
    const isEsp = Boolean(findThirdPartyEsp(dom));

    if (isLookalike) {
      lookalikeDomains.push(dom);
      maliciousScore += 40;
      corroboratingMaliciousSignals += 1;
      anomalies.push(
        `Brand lookalike / typosquatted domain detected: ${dom} (imitates ${orgContext.companyDomain}).`
      );
      evidenceReferences.push(`Lookalike domain: ${dom}`);
    } else if (isSuspiciousTld && !isEsp) {
      maliciousScore += 15;
      corroboratingMaliciousSignals += 1;
      anomalies.push(`High-risk TLD domain observed: ${dom}.`);
    }
  }

  // 6. BEC / Executive Impersonation & Account-Compromise Check (even under DMARC PASS!)
  const becLureKeywords =
    /\b(gift\s*card|apple\s+gift|visa\s+gift|wire\s+transfer|bank\s+details|routing\s+number|direct\s+deposit|payroll\s+change|w-?2\s+form|quick\s+(confidential\s+)?favor|can'?t\s+take\s+phone\s+calls|reply\s+by\s+email\s+only|scratch\s+off|redemption\s+code|keep\s+this\s+confidential|reimbursement\s+voucher)\b/i;
  const hasBecLure = becLureKeywords.test(combinedText);

  if (pre.vipImpersonated) {
    becScore += 45;
    corroboratingMaliciousSignals += 1;
    anomalies.push(
      `Possible VIP executive impersonation or compromised account: "${pre.vipImpersonated}" referenced (From: ${fromEmail || 'unknown'}).`
    );
  }
  if (hasBecLure) {
    becScore += 45;
    corroboratingMaliciousSignals += 1;
    anomalies.push(
      'Business Email Compromise (BEC) financial/secrecy lure detected (gift cards, wire/payroll request, or out-of-band secrecy).'
    );
  }
  if (FREE_WEBMAIL_DOMAINS.has(fromDomain) && (pre.vipImpersonated || hasBecLure)) {
    becScore += 20;
    anomalies.push(
      `Free webmail provider (${fromDomain}) used for an executive or finance-targeted request.`
    );
  }

  // Explicit Account Compromise / Authenticated BEC safeguard when DMARC PASS is present
  const dmarcPassedWithSuspiciousContent =
    pre.dmarc === 'PASS' && (hasBecLure || hasCredLure || Boolean(pre.vipImpersonated));
  if (dmarcPassedWithSuspiciousContent) {
    anomalies.push(
      'DMARC PASS does NOT guarantee legitimacy: suspicious BEC/phishing cues detected from an authenticated domain — investigate potential compromised account or abused legitimate mailbox.'
    );
    investigationGaps.push(
      'Review identity/sign-in logs (Entra ID / Okta) and mailbox forwarding rules for the authenticated sender to rule out account takeover.'
    );
  }

  // 7. Spam indicators
  if (
    /\b(unsubscribe|limited\s+time\s+offer|act\s+now|free\s+trial|promotional|click\s+here\s+to\s+claim)\b/i.test(
      combinedText
    ) &&
    maliciousScore < 20 &&
    becScore < 20
  ) {
    spamScore += 35;
  }

  // 8. Build defanged IoC list
  for (const url of pre.rawUrls) {
    const isIpUrl = /^https?:\/\/\d{1,3}(\.\d{1,3}){3}/i.test(url);
    const hasRedir = /[?&](redirect|url|next|target)=/i.test(url);
    const urlIsLookalike = lookalikeDomains.some((d) => url.toLowerCase().includes(d));
    const severity =
      isIpUrl || urlIsLookalike || hasRedir ? 'HIGH' : maliciousScore >= 40 ? 'MEDIUM' : 'INFO';
    const reason = isIpUrl
      ? 'Direct IP-hosted link bypassing standard domain reputation checks.'
      : urlIsLookalike
        ? `Lookalike credential-harvesting URL impersonating ${orgContext.companyDomain}.`
        : hasRedir
          ? 'Contains chained redirect parameter commonly abused in phishing.'
          : 'URL extracted locally from email content.';

    iocs.push({
      type: 'URL',
      value: defangIoCValue(url, 'URL'),
      riskReason: defangNarrativeText(reason),
      severity,
    });
  }

  for (const dom of pre.rawDomains) {
    const isEsp = Boolean(findThirdPartyEsp(dom));
    const isLookalike = lookalikeDomains.includes(dom);
    const isFreeWebmail = FREE_WEBMAIL_DOMAINS.has(dom);
    const severity = isLookalike
      ? 'HIGH'
      : isFreeWebmail && becScore >= 40
        ? 'MEDIUM'
        : isEsp && alignmentStatus === 'THIRD_PARTY_RELAY'
          ? 'INFO'
          : maliciousScore >= 40
            ? 'MEDIUM'
            : 'LOW';

    const reason = isLookalike
      ? `Typosquatted/lookalike domain targeting ${orgContext.companyDomain}.`
      : isFreeWebmail && becScore >= 40
        ? 'Free webmail domain abused in suspected executive BEC impersonation.'
        : isEsp
          ? 'Recognized third-party email service provider relay domain.'
          : dom === replyToDomain && alignmentStatus === 'MISMATCH'
            ? 'Off-domain Reply-To destination capturing victim replies.'
            : 'External domain observed in headers or body.';

    iocs.push({
      type: 'DOMAIN',
      value: defangIoCValue(dom, 'DOMAIN'),
      riskReason: defangNarrativeText(reason),
      severity,
    });
  }

  for (const ip of [...pre.rawIps, ...pre.rawIpv6s]) {
    iocs.push({
      type: 'IP',
      value: defangIoCValue(ip, 'IP'),
      riskReason: defangNarrativeText(
        maliciousScore >= 40
          ? 'Originating or embedded IP address associated with suspicious delivery infrastructure.'
          : 'Originating relay IP address extracted from SMTP headers.'
      ),
      severity: maliciousScore >= 40 ? 'HIGH' : 'INFO',
    });
  }

  for (const hash of pre.rawHashes) {
    iocs.push({
      type: 'FILE_HASH',
      value: hash,
      riskReason: 'SHA-256/MD5 file hash extracted passively from attachment metadata or content.',
      severity: hasHighRiskAttachment(pre.attachments) ? 'HIGH' : 'MEDIUM',
    });
  }

  // 9. Final Verdict & MITRE ATT&CK Classification (enforcing forensic invariants!)
  let verdict: VerdictType = 'BENIGN';
  let confidenceScore = 76;
  let confidenceLimitations =
    'Deterministic local rule evaluation only; live threat-intelligence grounding and dynamic sandbox detonation were not executed.';
  let mitreAttack: MitreAttackRef = {
    techniqueId: 'N/A',
    techniqueName: 'No Malicious Technique Identified',
    tactic: 'None',
  };
  let recommendedAction = 'Close as Benign — No Containment Required';

  const dkimAndDmarcPassWithNoThreats =
    pre.dkim === 'PASS' &&
    pre.dmarc === 'PASS' &&
    corroboratingMaliciousSignals === 0 &&
    becScore === 0;

  const spfFailureOnly =
    (pre.spf === 'FAIL' ||
      pre.spf === 'SOFTFAIL' ||
      pre.spf === 'TEMPERROR' ||
      pre.spf === 'PERMERROR') &&
    !dkimAndDmarcPassWithNoThreats &&
    corroboratingMaliciousSignals === 0 &&
    becScore === 0;

  if (spfFailureOnly) {
    // FORENSIC INVARIANT: Never classify as MALICIOUS solely due to SPF failure
    verdict = 'INCONCLUSIVE';
    confidenceScore = 52;
    confidenceLimitations =
      'SPF failure/error observed with zero corroborating malicious content, URL, attachment, or BEC indicators. Forwarding or mailing-list relays commonly break SPF without malicious intent.';
    mitreAttack = {
      techniqueId: 'N/A',
      techniqueName: 'Unconfirmed Authentication Anomaly',
      tactic: 'None',
    };
    recommendedAction =
      'Hold for Tier-2 Verification — Confirm Forwarding Path & Sender Legitimacy Before Blocking';
    investigationGaps.push(
      'Check email gateway hop history and contact sender out-of-band to determine whether SPF failure was caused by legitimate forwarding.'
    );
  } else if (maliciousScore >= 45 && maliciousScore >= becScore && corroboratingMaliciousSignals > 0) {
    verdict = 'MALICIOUS';
    confidenceScore = Math.min(95, 65 + Math.round(maliciousScore * 0.3));
    mitreAttack = hasHighRiskAttachment(pre.attachments)
      ? {
          techniqueId: 'T1566.001',
          techniqueName: 'Spearphishing Attachment',
          tactic: 'Initial Access',
        }
      : {
          techniqueId: pre.rawUrls.length > 0 ? 'T1566.002' : 'T1566',
          techniqueName: pre.rawUrls.length > 0 ? 'Spearphishing Link' : 'Phishing',
          tactic: 'Initial Access',
        };
    recommendedAction = 'Purge Tenant-Wide, Block Domains/IPs & Reset Compromised Sessions';
  } else if (becScore >= 45) {
    verdict = 'SUSPICIOUS_BEC';
    confidenceScore = Math.min(92, 62 + Math.round(becScore * 0.3));
    mitreAttack = dmarcPassedWithSuspiciousContent
      ? {
          techniqueId: 'T1534',
          techniqueName: 'Internal Spearphishing / Compromised Account BEC',
          tactic: 'Lateral Movement',
        }
      : {
          techniqueId: 'T1656',
          techniqueName: 'Impersonation (Business Email Compromise)',
          tactic: 'Defense Evasion / Initial Access',
        };
    recommendedAction = dmarcPassedWithSuspiciousContent
      ? 'Verify Out-of-Band, Hold Payments & Audit Sender Mailbox for Account Takeover'
      : 'Quarantine Message, Warn Target User & Verify Out-of-Band with Executive';
  } else if (maliciousScore >= 25 || becScore >= 25) {
    verdict = 'SUSPICIOUS_BEC';
    confidenceScore = 64;
    mitreAttack = {
      techniqueId: 'T1566.002',
      techniqueName: 'Spearphishing Link / Social Engineering',
      tactic: 'Initial Access',
    };
    recommendedAction = 'Quarantine for Manual Tier-2 Review & Hold Pending Verification';
  } else if (spamScore >= 30) {
    verdict = 'SPAM';
    confidenceScore = 72;
    mitreAttack = {
      techniqueId: 'N/A',
      techniqueName: 'Unsolicited Bulk Commercial Email',
      tactic: 'None',
    };
    recommendedAction = 'Move to Junk & Update Anti-Spam Sender Rules';
  } else if (!fromDomain && !body.trim()) {
    verdict = 'INCONCLUSIVE';
    confidenceScore = 40;
    confidenceLimitations = 'Insufficient email headers and body content to reach a high-confidence verdict.';
    recommendedAction = 'Request Full .eml Headers & Message Body From Reporting User';
  } else {
    verdict = 'BENIGN';
    confidenceScore = pre.dkim === 'PASS' && pre.dmarc === 'PASS' ? 78 : 66;
    confidenceLimitations =
      pre.dmarc === 'PASS'
        ? 'DMARC PASS confirms domain authorization only and does NOT guarantee account integrity; verify any unexpected financial or credential requests out-of-band.'
        : 'No malicious indicators found locally, though incomplete authentication headers limit certainty.';
    recommendedAction = 'Close Ticket as Legitimate Vendor/Business Communication';
  }

  if (mitreAttack.techniqueId !== 'N/A' && !mitreTechniques.some((m) => m.techniqueId === mitreAttack.techniqueId)) {
    mitreTechniques.unshift(mitreAttack);
  }
  if (pre.rawUrls.length > 0 && verdict === 'MALICIOUS' && !mitreTechniques.some((m) => m.techniqueId === 'T1566.002')) {
    mitreTechniques.push({
      techniqueId: 'T1566.002',
      techniqueName: 'Spearphishing Link',
      tactic: 'Initial Access',
    });
  }

  const { severity, priority } = deriveSeverityAndPriority(verdict);

  // 10. Executive Rationale (2-3 crisp bullets)
  if (verdict === 'MALICIOUS') {
    rationale.push(
      `Local forensic rules flagged high-confidence phishing indicators including ${
        lookalikeDomains.length > 0
          ? `lookalike domain impersonation (${lookalikeDomains[0]})`
          : hasHighRiskAttachment(pre.attachments)
            ? `high-risk attachment (${pre.attachments[0]?.filename})`
            : pre.dmarc === 'FAIL'
              ? `DMARC authentication failure (p=${pre.dmarcPolicy})`
              : 'suspicious credential-harvesting links'
      }.`
    );
    if (hasOpenRedirect || hasRawIpUrl || hasCredLure) {
      rationale.push(
        'Message combines urgent credential-verification language with deceptive link infrastructure (open redirect, raw IP, or non-corporate SSO host).'
      );
    }
    if (pre.promptInjectionDetected) {
      rationale.push(
        'Embedded prompt-injection evasion syntax was neutralized and recorded as an adversarial tampering indicator.'
      );
    }
  } else if (verdict === 'SUSPICIOUS_BEC') {
    rationale.push(
      dmarcPassedWithSuspiciousContent
        ? `Despite header-reported DMARC=PASS for ${fromDomain || 'the sender'}, message exhibits executive/financial BEC cues targeting ${orgContext.targetDepartment} — potential compromised account.`
        : pre.vipImpersonated
          ? `External or unaligned message impersonates protected VIP ${pre.vipImpersonated} targeting the ${orgContext.targetDepartment} department.`
          : `Header alignment anomalies and social-engineering cues targeting ${orgContext.targetDepartment} indicate suspected BEC activity.`
    );
    if (hasBecLure) {
      rationale.push(
        'Body contains classic BEC urgency/secrecy lures (gift cards, confidential favor, wire transfer, or out-of-band financial action).'
      );
    }
  } else if (verdict === 'INCONCLUSIVE') {
    rationale.push(
      spfFailureOnly
        ? `Header-reported SPF=${pre.spf} was observed without corroborating malicious URLs, lookalike domains, attachments, or BEC lures; per SOC policy, SPF failure alone is not classified as MALICIOUS.`
        : 'Supplied email evidence is incomplete and requires additional headers, body content, or telemetry before closing.'
    );
    rationale.push(
      'Review the Received hop chain for legitimate forwarding/mailing-list relays and corroborate sender intent before taking containment action.'
    );
  } else if (verdict === 'BENIGN') {
    rationale.push(
      thirdPartyMailerNote
        ? `Header-reported authentication checks (DKIM=${pre.dkim}, DMARC=${pre.dmarc}) passed for ${fromDomain || 'the sender'}, and Return-Path routing through ${pre.thirdPartyEspDetected} matches standard third-party ESP behavior.`
        : `No malicious URLs, typosquatted domains, high-risk attachments, or executive impersonation lures were detected by deterministic local rules (SPF=${pre.spf}, DKIM=${pre.dkim}, DMARC=${pre.dmarc}).`
    );
    rationale.push(
      'Note: Passing DMARC/SPF alone does not rule out compromised vendor accounts; confirm any unexpected payment or login request out-of-band.'
    );
  } else {
    rationale.push(
      'Email exhibits unsolicited bulk/promotional characteristics without high-risk credential harvesting or BEC indicators.'
    );
  }

  if (hasScreenshot) {
    rationale.push(
      'Note: Attached screenshot requires visual AI inspection once Gemini quota resets (local rule engine analyzed headers and text only).'
    );
    investigationGaps.push(
      'Visual screenshot inspection and embedded QR analysis were deferred while in Local Fallback Mode.'
    );
  }

  // 11. SIEM Hunt Queries (RAW non-defanged, query-injection-escaped values + similar-campaign hunts)
  const siemQueries = buildDeterministicSiemQueries({
    fromEmail,
    replyToEmail,
    returnPathEmail,
    subject: pre.subject,
    messageId: pre.messageId,
    originatingIp: pre.originatingIp,
    ipv4s: pre.rawIps,
    ipv6s: pre.rawIpv6s,
    domains: pre.rawDomains,
    urls: pre.rawUrls,
    sha256Hashes: pre.rawHashes,
  });

  // 12. Tailored Remediation Playbook (text only — deterministic PowerShell templates attached server-side)
  const primaryBlockDomains =
    lookalikeDomains.length > 0
      ? lookalikeDomains
      : pre.rawDomains.filter((d) => !findThirdPartyEsp(d)).slice(0, 3);
  const safeSubjectTerm = (pre.subject || 'Reported Phishing').replace(/"/g, '').slice(0, 80);
  const remediationPlaybook: RemediationStep[] = [];

  if (verdict === 'MALICIOUS') {
    remediationPlaybook.push({
      phase: 'CONTAIN',
      title: 'Purge Malicious Email Across All Tenant Mailboxes',
      action: defangNarrativeText(
        `Preview and soft-delete all delivered copies matching sender ${fromEmail || 'unknown'} or subject "${safeSubjectTerm}" across ${orgContext.companyDomain} mailboxes to stop additional employees from clicking.`
      ),
      owner: 'Messaging / SOC Tier-2',
    });

    remediationPlaybook.push({
      phase: 'ERADICATE',
      title: 'Block Malicious Domains, IPs & Attachment Hashes',
      action: defangNarrativeText(
        `Add ${primaryBlockDomains.length > 0 ? primaryBlockDomains.join(', ') : 'the malicious sender domain'}${pre.originatingIp ? `, relay IP ${pre.originatingIp}` : ''}${pre.attachments.length > 0 ? `, and attachment SHA-256 hash(es)` : ''} to your Email Gateway Tenant Block List and Defender/EDR indicators after -WhatIf validation.`
      ),
      owner: 'SOC Tier-2 / Network Sec',
    });

    remediationPlaybook.push({
      phase: 'RECOVER',
      title: 'Revoke Active Sessions, Reset Credentials & Audit Mailbox Rules',
      action: defangNarrativeText(
        `Identify every user who clicked embedded links via the SIEM Web/UrlInfo hunt query. Immediately revoke active SSO/M365 refresh tokens, force password + MFA re-enrollment, and inspect Exchange inbox forwarding rules for attacker persistence.`
      ),
      owner: 'IAM / Incident Response',
    });

    remediationPlaybook.push({
      phase: 'HARDEN',
      title:
        lookalikeDomains.length > 0
          ? 'Submit Lookalike Domain Takedown & Enforce DMARC Reject'
          : 'Harden DMARC Policy & Credential-Phish Protections',
      action: defangNarrativeText(
        lookalikeDomains.length > 0
          ? `File an abuse/takedown report with the registrar hosting lookalike domain ${lookalikeDomains[0]}, verify DMARC enforcement (p=reject) on ${orgContext.companyDomain}, and enable FIDO2/phishing-resistant MFA for high-risk accounts.`
          : `Confirm DMARC enforcement (p=reject) on ${orgContext.companyDomain}, enable Safe Links/URL time-of-click rewriting, and enforce phishing-resistant MFA.`
      ),
      owner: 'Security Engineering',
    });
  } else if (verdict === 'SUSPICIOUS_BEC') {
    remediationPlaybook.push({
      phase: 'CONTAIN',
      title: 'Quarantine BEC Thread & Halt Any Pending Financial Action',
      action: defangNarrativeText(
        `Quarantine all copies from ${fromEmail || 'the impersonating sender'}${replyToEmail && replyToEmail !== fromEmail ? ` (Reply-To: ${replyToEmail})` : ''} across the ${orgContext.targetDepartment} department and immediately confirm no gift cards, wire transfers, or payroll changes were executed.`
      ),
      owner: 'SOC Tier-2 / Finance Ops',
    });

    remediationPlaybook.push({
      phase: 'ERADICATE',
      title: dmarcPassedWithSuspiciousContent
        ? 'Investigate Potential Sender Account Takeover & Verify Out-of-Band'
        : 'Verify Out-of-Band & Block Impersonation Reply-To Address',
      action: defangNarrativeText(
        dmarcPassedWithSuspiciousContent
          ? `Confirm via known internal phone/Slack with ${pre.vipImpersonated || 'the sender'} whether they authored this message. Audit their Entra ID/Okta sign-ins and mailbox rules for compromise.`
          : `Confirm via known internal phone/Slack with ${pre.vipImpersonated || 'the named executive'} that they never sent this request. Block both the free-webmail sender and any off-domain Reply-To address in the Secure Email Gateway.`
      ),
      owner: 'SOC Tier-2',
    });

    remediationPlaybook.push({
      phase: 'RECOVER',
      title: 'Check Target User Replies & Bank/Vendor Change Requests',
      action: defangNarrativeText(
        `Run the SIEM Email hunt query to confirm whether any ${orgContext.targetDepartment} staff replied or shared sensitive information. If payment occurred, contact your bank fraud desk and file an IC3/fraud recall immediately.`
      ),
      owner: 'Incident Response / Finance',
    });

    remediationPlaybook.push({
      phase: 'HARDEN',
      title: 'Enable Executive Display-Name Impersonation Protection Rules',
      action: defangNarrativeText(
        `Add protected VIPs (${orgContext.vipExecutives.slice(0, 3).map((v) => v.name).join(', ') || 'C-suite executives'}) to Microsoft Defender Anti-Phishing User Impersonation Protection and deploy an external-sender warning banner for emails matching executive names.`
      ),
      owner: 'Messaging Security',
    });
  } else if (verdict === 'INCONCLUSIVE') {
    remediationPlaybook.push({
      phase: 'CONTAIN',
      title: 'Hold Message Pending Tier-2 Header & Sender Verification',
      action: defangNarrativeText(
        `Keep the message under review without automated deletion. Inspect the full Received hop chain and verify out-of-band whether ${fromEmail || 'the sender'} legitimately transmitted this email via a forwarding service.`
      ),
      owner: 'SOC Tier-2',
    });
    remediationPlaybook.push({
      phase: 'HARDEN',
      title: 'Document Forwarding / SPF Alignment Exception if Legitimate',
      action: defangNarrativeText(
        `If confirmed benign, verify whether ARC sealing or mailing-list forwarding caused SPF=${pre.spf} and tune gateway authentication rules accordingly.`
      ),
      owner: 'Messaging Security',
    });
  } else if (verdict === 'SPAM') {
    remediationPlaybook.push({
      phase: 'CONTAIN',
      title: 'Move Message to Junk & Suppress Bulk Sender',
      action: defangNarrativeText(
        `Move the message to Junk across affected mailboxes and submit the sender (${fromEmail || 'bulk sender'}) as spam to your email gateway filter.`
      ),
      owner: 'SOC Tier-1 / Messaging',
    });
    remediationPlaybook.push({
      phase: 'HARDEN',
      title: 'Tune Anti-Spam Bulk Thresholds',
      action: defangNarrativeText(
        `Review Bulk Complaint Level (BCL) filtering thresholds if repeated unsolicited marketing waves reach ${orgContext.targetDepartment} inboxes.`
      ),
      owner: 'Messaging Security',
    });
  } else {
    remediationPlaybook.push({
      phase: 'CONTAIN',
      title: 'Close Ticket as Benign — No Purge Required',
      action: defangNarrativeText(
        `Message showed no malicious indicators${pre.thirdPartyEspDetected ? ` (authorized third-party ESP: ${pre.thirdPartyEspDetected})` : ''}. Release from quarantine if held and notify the reporting employee.`
      ),
      owner: 'SOC Tier-1',
    });
    remediationPlaybook.push({
      phase: 'HARDEN',
      title: 'Document Verified Vendor Relay Pattern',
      action: defangNarrativeText(
        `Record ${fromDomain || 'this vendor domain'}${pre.thirdPartyEspDetected ? ` via ${pre.thirdPartyEspDetected}` : ''} in your SOC known-good vendor reference so future alerts resolve quickly without false-positive escalations.`
      ),
      owner: 'SOC Operations',
    });
  }

  // 13. Employee Response Draft
  const employeeDraft =
    verdict === 'MALICIOUS'
      ? {
          subject: `Security Alert: Confirmed Phishing Attempt — ${pre.subject || fileName || 'Reported Email'}`,
          body: `Hi there,\n\nThank you for reporting this email to the Security Operations Center. Our analysis confirmed it is a malicious phishing attempt designed to harvest credentials or deliver malicious content.\n\nWe have quarantined this message and initiated tenant-wide containment. Please delete the email if it is still in your inbox and do not click any links or open attachments. If you entered your password or approved an MFA prompt, please notify IT Security immediately so we can reset your credentials and revoke active sessions.\n\nBest regards,\nSecurity Operations Center`,
        }
      : verdict === 'SUSPICIOUS_BEC'
        ? {
            subject: `Security Alert: Suspected Business Email Compromise (BEC) — ${pre.subject || 'Reported Email'}`,
            body: `Hi there,\n\nThank you for flagging this message. Our triage indicates this is a suspected Business Email Compromise (BEC) attempt.\n\nPlease do not reply to the sender, purchase gift cards, or process any payment or account changes. Always verify unusual executive or financial requests through a known internal phone number or official corporate directory.\n\nBest regards,\nSecurity Operations Center`,
          }
        : verdict === 'INCONCLUSIVE'
          ? {
              subject: `Security Review In Progress — ${pre.subject || 'Reported Email'}`,
              body: `Hi there,\n\nThank you for reporting this message. Our initial review found an authentication anomaly (such as an SPF routing mismatch) without clear malicious content, so our team is performing additional verification.\n\nPlease hold off on replying, clicking links, or taking financial action until we confirm the sender's legitimacy.\n\nBest regards,\nSecurity Operations Center`,
            }
          : {
              subject: `Update on Your Reported Email — ${pre.subject || 'Security Review Complete'}`,
              body: `Hi there,\n\nThank you for being proactive and reporting this message to the Security Operations Center. Our deterministic header and content review did not identify malicious phishing indicators or domain spoofing.\n\nIf you were expecting this communication, it appears safe to handle normally. As always, verify any unexpected billing or login requests directly through your bookmarked vendor portal.\n\nBest regards,\nSecurity Operations Center`,
            };

  return {
    id:
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `local-${Date.now()}`,
    analyzedAt: new Date().toISOString(),
    subjectSummary: defangNarrativeText(
      pre.subject || fileName || 'Reported Email Investigation (Local Rule-Based Triage)'
    ),
    verdict,
    severity,
    priority,
    confidenceScore,
    confidenceLimitations: defangNarrativeText(confidenceLimitations),
    mitreAttack,
    mitreTechniques,
    recommendedAction: defangNarrativeText(recommendedAction),
    promptInjectionDetected: pre.promptInjectionDetected,
    promptInjectionDetails: pre.promptInjectionDetected
      ? defangNarrativeText(
          `Active prompt-injection evasion attempt detected locally: ${pre.promptInjectionReasons.join('; ')}.`
        )
      : '',
    executiveRationale: rationale.slice(0, 3).map((r) => defangNarrativeText(r)),
    evidenceReferences: evidenceReferences.map((e) => defangNarrativeText(e)),
    investigationGaps: Array.from(new Set(investigationGaps)).map((g) => defangNarrativeText(g)),
    groundingSummary:
      'Live Google Search Grounding was skipped while operating in Local Rule-Based Fallback Mode. Verify unfamiliar sender domains against official corporate records when AI quota resumes.',
    groundingSources: [],
    authForensics: {
      spf: pre.spf,
      dkim: pre.dkim,
      dmarc: pre.dmarc,
      dmarcPolicy: pre.dmarcPolicy,
      spfAligned: pre.spfAligned,
      dkimAligned: pre.dkimAligned,
      dkimVerificationNote: defangNarrativeText(pre.dkimVerificationNote),
      fromAddress: defangNarrativeText(pre.fromAddress),
      toAddress: defangNarrativeText(pre.toAddress),
      ccAddress: defangNarrativeText(pre.ccAddress),
      replyToAddress: defangNarrativeText(pre.replyToAddress),
      returnPath: defangNarrativeText(pre.returnPath),
      dateHeader: pre.dateHeader,
      messageId: defangNarrativeText(pre.messageId),
      receivedChain: pre.receivedChain.map((hop) => defangNarrativeText(hop)),
      attachments: pre.attachments,
      alignmentStatus,
      alignmentDetails: defangNarrativeText(alignmentDetails),
      originatingIp: pre.originatingIp
        ? defangIoCValue(pre.originatingIp, 'IP')
        : 'Not found in headers',
      thirdPartyMailerNote: defangNarrativeText(thirdPartyMailerNote),
      anomalies: anomalies.map((a) => defangNarrativeText(a)),
    },
    iocs,
    remediationPlaybook,
    siemQueries,
    employeeResponseDraft: {
      subject: defangNarrativeText(employeeDraft.subject),
      body: defangNarrativeText(employeeDraft.body),
    },
    analysisMode: params.analysisMode ?? 'LOCAL_FALLBACK',
    quotaExhausted: params.quotaExhausted,
    quotaMessage: params.quotaMessage,
    retryAfterSeconds: params.retryAfterSeconds,
  };
}
