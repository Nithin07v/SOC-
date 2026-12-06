import type {
  AnalysisMode,
  AuthCheckStatus,
  ExtractedIoC,
  OrganizationContext,
  QuotaExhaustedReason,
  RemediationStep,
  TriageReport,
  VerdictType,
} from '../types/triage.ts';
import {
  defangIoCValue,
  defangNarrativeText,
  sanitizeAndScanPromptInjection,
} from './defang.ts';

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

export interface LocalPreExtractionSummary {
  subject: string;
  fromAddress: string;
  replyToAddress: string;
  returnPath: string;
  spf: AuthCheckStatus;
  dkim: AuthCheckStatus;
  dmarc: AuthCheckStatus;
  originatingIp: string;
  rawUrls: string[];
  rawDomains: string[];
  rawIps: string[];
  rawHashes: string[];
  promptInjectionDetected: boolean;
  promptInjectionReasons: string[];
  vipImpersonated: string | null;
  thirdPartyEspDetected: string | null;
  ruleHits: string[];
}

function parseHeadersMap(rawHeaders: string): {
  single: Record<string, string>;
  receivedLines: string[];
  authResultsLines: string[];
} {
  const unfolded = rawHeaders.replace(/\r?\n[ \t]+/g, ' ');
  const single: Record<string, string> = {};
  const receivedLines: string[] = [];
  const authResultsLines: string[] = [];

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
    if (!single[key]) {
      single[key] = val;
    }
  }

  return { single, receivedLines, authResultsLines };
}

function extractEmailAddress(headerVal: string): string {
  if (!headerVal) return '';
  const angleMatch = headerVal.match(/<([^<>\s]+@[^<>\s]+)>/);
  if (angleMatch?.[1]) return angleMatch[1].trim().toLowerCase();
  const bareMatch = headerVal.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
  return bareMatch ? bareMatch[0].trim().toLowerCase() : '';
}

function extractDomainFromEmail(email: string): string {
  const idx = email.lastIndexOf('@');
  return idx > -1 ? email.slice(idx + 1).toLowerCase().replace(/[^a-z0-9.-]/g, '') : '';
}

function parseAuthMechanism(
  authText: string,
  receivedSpf: string,
  mechanism: 'spf' | 'dkim' | 'dmarc'
): AuthCheckStatus {
  const regex = new RegExp(`\\b${mechanism}\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror|hardfail)`, 'i');
  const match = authText.match(regex);
  let raw = match?.[1]?.toLowerCase() || '';

  if (!raw && mechanism === 'spf' && receivedSpf) {
    const spfLead = receivedSpf.trim().match(/^(pass|fail|softfail|neutral|none|temperror|permerror)/i);
    if (spfLead?.[1]) raw = spfLead[1].toLowerCase();
  }

  switch (raw) {
    case 'pass':
      return 'PASS';
    case 'fail':
    case 'hardfail':
    case 'permerror':
      return 'FAIL';
    case 'softfail':
      return 'SOFTFAIL';
    case 'neutral':
    case 'temperror':
      return 'NEUTRAL';
    case 'none':
      return 'NONE';
    default:
      return 'UNKNOWN';
  }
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

function extractOriginatingIp(
  single: Record<string, string>,
  receivedLines: string[]
): string {
  const ipv4Regex = /\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b/g;

  const candidates: string[] = [];
  if (single['x-originating-ip']) {
    candidates.push(single['x-originating-ip']);
  }
  if (single['received-spf']) {
    candidates.push(single['received-spf']);
  }
  // Oldest external Received hop first (bottom of headers)
  for (let i = receivedLines.length - 1; i >= 0; i -= 1) {
    candidates.push(receivedLines[i]);
  }

  for (const text of candidates) {
    const matches = text.match(ipv4Regex) || [];
    for (const ip of matches) {
      if (!isPrivateOrReservedIpv4(ip)) {
        return ip;
      }
    }
  }
  return '';
}

function extractRawUrlsAndRedirects(text: string): string[] {
  const found = new Set<string>();
  const urlRegex = /\bhttps?:\/\/[^\s"'<>()[\]]+/gi;
  const matches = text.match(urlRegex) || [];

  for (const raw of matches) {
    const cleaned = raw.replace(/[.,;!?)]+$/, '');
    if (cleaned.length < 10) continue;
    found.add(cleaned);

    // Inspect query parameters for nested redirect URLs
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

function extractFileHashes(text: string): string[] {
  const hashes = new Set<string>();
  const sha256 = text.match(/\b[a-fA-F0-9]{64}\b/g) || [];
  const md5 = text.match(/\b[a-fA-F0-9]{32}\b/g) || [];
  for (const h of [...sha256, ...md5]) {
    hashes.add(h.toLowerCase());
  }
  return Array.from(hashes).slice(0, 10);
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

function escapeSplunkValue(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function escapeKqlValue(val: string): string {
  return val.replace(/'/g, "''");
}

function buildLocalSiemQueries(params: {
  fromEmail: string;
  replyToEmail: string;
  originatingIp: string;
  domains: string[];
  urls: string[];
}): { splunkSpl: string; sentinelKql: string; wazuhOpenSearch: string } {
  const senderTerms = Array.from(
    new Set([params.fromEmail, params.replyToEmail].filter(Boolean))
  );
  const domains = params.domains.slice(0, 5);
  const urls = params.urls.slice(0, 3);
  const ip = params.originatingIp;

  // 1. Splunk SPL (CIM Email / Web datamodels) — RAW values intentionally preserved
  const splunkEmailFilters: string[] = [];
  for (const s of senderTerms) {
    splunkEmailFilters.push(`All_Email.src_user="${escapeSplunkValue(s)}"`);
  }
  for (const d of domains) {
    splunkEmailFilters.push(`All_Email.src_user="*@${escapeSplunkValue(d)}"`);
  }
  if (ip) {
    splunkEmailFilters.push(`All_Email.src="${escapeSplunkValue(ip)}"`);
  }

  const splunkWebFilters: string[] = [];
  for (const d of domains) {
    splunkWebFilters.push(`Web.url="*${escapeSplunkValue(d)}*"`);
  }
  if (ip) {
    splunkWebFilters.push(`Web.dest="${escapeSplunkValue(ip)}"`);
  }

  const splunkEmailQuery = `| tstats summariesonly=t count values(All_Email.recipient) as recipients values(All_Email.subject) as subjects from datamodel=Email where (${splunkEmailFilters.length > 0 ? splunkEmailFilters.join(' OR ') : 'All_Email.action=*'}) by All_Email.src_user All_Email.src _time span=1h\n| sort -count`;

  const splunkWebQuery =
    splunkWebFilters.length > 0
      ? `\n\n// Web Proxy / Click-Through Hunt (CIM Web Datamodel)\n| tstats summariesonly=t count values(Web.user) as users values(Web.url) as urls from datamodel=Web where (${splunkWebFilters.join(' OR ')}) by Web.src Web.dest _time span=1h\n| sort -count`
      : '';

  // 2. Microsoft Sentinel KQL (EmailEvents & EmailUrlInfo) — RAW values preserved
  const kqlSenderList = senderTerms.map((s) => `'${escapeKqlValue(s)}'`).join(', ');
  const kqlDomainList = domains.map((d) => `'${escapeKqlValue(d)}'`).join(', ');
  const kqlUrlList = urls.map((u) => `'${escapeKqlValue(u)}'`).join(', ');

  const kqlEmailClauses: string[] = [];
  if (kqlSenderList) {
    kqlEmailClauses.push(`SenderFromAddress in~ (${kqlSenderList})`);
  }
  if (kqlDomainList) {
    kqlEmailClauses.push(`SenderFromDomain in~ (${kqlDomainList})`);
  }
  if (ip) {
    kqlEmailClauses.push(`SenderIPv4 == '${escapeKqlValue(ip)}'`);
  }

  const kqlUrlSection =
    domains.length > 0 || urls.length > 0
      ? `\n\n// Associated URL Exposure Hunt\nEmailUrlInfo\n| where Timestamp > ago(7d)\n| where ${[
          kqlDomainList ? `UrlDomain in~ (${kqlDomainList})` : '',
          kqlUrlList ? `Url in~ (${kqlUrlList})` : '',
        ]
          .filter(Boolean)
          .join(' or ')}\n| join kind=inner (EmailEvents | where Timestamp > ago(7d)) on NetworkMessageId\n| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, Url, UrlDomain, DeliveryAction`
      : '';

  const sentinelKql = `EmailEvents\n| where Timestamp > ago(7d)\n| where ${kqlEmailClauses.length > 0 ? kqlEmailClauses.join(' or ') : 'isnotempty(SenderFromAddress)'}\n| project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, SenderFromDomain, SenderIPv4, Subject, DeliveryAction, ThreatTypes\n| sort by Timestamp desc${kqlUrlSection}`;

  // 3. Wazuh / OpenSearch (data.* schema) — RAW values preserved
  const wazuhClauses: string[] = [];
  for (const s of senderTerms) {
    wazuhClauses.push(`data.mail.from:"${escapeSplunkValue(s)}"`);
  }
  for (const d of domains) {
    wazuhClauses.push(`data.url:*${d}* OR data.dns.question.name:"${escapeSplunkValue(d)}"`);
  }
  if (ip) {
    wazuhClauses.push(`data.srcip:"${escapeSplunkValue(ip)}" OR data.dstip:"${escapeSplunkValue(ip)}"`);
  }

  const wazuhOpenSearch = `(rule.groups:("mail" OR "email" OR "web" OR "proxy" OR "dns")) AND (${wazuhClauses.length > 0 ? wazuhClauses.join(' OR ') : 'data.mail.from:*'})`;

  return {
    splunkSpl: `${splunkEmailQuery}${splunkWebQuery}`,
    sentinelKql,
    wazuhOpenSearch,
  };
}

/**
 * Runs zero-API-cost deterministic email header, IoC, alignment, BEC, and phishing checks.
 */
export function runLocalPreExtraction(
  headers: string,
  body: string,
  orgContext: OrganizationContext
): LocalPreExtractionSummary {
  const { single, receivedLines, authResultsLines } = parseHeadersMap(headers);
  const combinedAuth = authResultsLines.join(' ; ');
  const receivedSpf = single['received-spf'] || '';

  const subject = single['subject'] || '';
  const fromHeader = single['from'] || '';
  const replyToHeader = single['reply-to'] || '';
  const returnPathHeader = single['return-path'] || '';

  const fromEmail = extractEmailAddress(fromHeader);
  const replyToEmail = extractEmailAddress(replyToHeader);
  const returnPathEmail = extractEmailAddress(returnPathHeader);

  const fromDomain = extractDomainFromEmail(fromEmail);
  const replyToDomain = extractDomainFromEmail(replyToEmail);
  const returnPathDomain = extractDomainFromEmail(returnPathEmail);

  const spf = parseAuthMechanism(combinedAuth, receivedSpf, 'spf');
  const dkim = parseAuthMechanism(combinedAuth, receivedSpf, 'dkim');
  const dmarc = parseAuthMechanism(combinedAuth, receivedSpf, 'dmarc');
  const originatingIp = extractOriginatingIp(single, receivedLines);

  const rawUrls = extractRawUrlsAndRedirects(`${headers}\n${body}`);
  const rawHashes = extractFileHashes(`${headers}\n${body}`);

  const domainSet = new Set<string>();
  const ipSet = new Set<string>();
  if (originatingIp) ipSet.add(originatingIp);

  for (const urlStr of rawUrls) {
    try {
      const u = new URL(urlStr);
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname)) {
        if (!isPrivateOrReservedIpv4(u.hostname)) ipSet.add(u.hostname);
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

  const injectionScan = sanitizeAndScanPromptInjection(headers, body);
  const thirdPartyEspDetected = findThirdPartyEsp(returnPathDomain);

  // Check VIP Executive impersonation
  const combinedLower = `${fromHeader}\n${subject}\n${body}`.toLowerCase();
  let vipImpersonated: string | null = null;
  for (const vip of orgContext.vipExecutives) {
    const nameLower = vip.name.trim().toLowerCase();
    if (nameLower.length >= 4 && combinedLower.includes(nameLower)) {
      // Flag impersonation if sender is not from official company domain or Reply-To diverges externally
      const senderIsInternal =
        fromDomain && isSameOrSubdomain(fromDomain, orgContext.companyDomain) && dmarc === 'PASS';
      const replyToExternal =
        replyToDomain && !isSameOrSubdomain(replyToDomain, orgContext.companyDomain);
      if (!senderIsInternal || replyToExternal) {
        vipImpersonated = `${vip.name} (${vip.title})`;
        break;
      }
    }
  }

  const ruleHits: string[] = [];
  if (injectionScan.detected) {
    ruleHits.push('Prompt-injection evasion syntax detected');
  }
  if (spf === 'FAIL' || dmarc === 'FAIL') {
    ruleHits.push(`Authentication failure (${spf === 'FAIL' ? 'SPF=FAIL' : ''}${spf === 'FAIL' && dmarc === 'FAIL' ? ', ' : ''}${dmarc === 'FAIL' ? 'DMARC=FAIL' : ''})`);
  }
  if (replyToDomain && fromDomain && !isSameOrSubdomain(replyToDomain, fromDomain)) {
    ruleHits.push(`Reply-To domain mismatch (${fromDomain} vs ${replyToDomain})`);
  }
  if (vipImpersonated) {
    ruleHits.push(`External VIP impersonation candidate: ${vipImpersonated}`);
  }

  const brandRoot = extractBrandRoot(orgContext.companyDomain);
  for (const dom of domainSet) {
    if (brandRoot && dom.includes(brandRoot) && !isSameOrSubdomain(dom, orgContext.companyDomain)) {
      ruleHits.push(`Lookalike / typosquatted domain referencing ${brandRoot}: ${dom}`);
    }
  }

  return {
    subject,
    fromAddress: fromHeader || 'Not specified',
    replyToAddress: replyToHeader || 'Not specified',
    returnPath: returnPathHeader || 'Not specified',
    spf,
    dkim,
    dmarc,
    originatingIp,
    rawUrls,
    rawDomains: Array.from(domainSet),
    rawIps: Array.from(ipSet),
    rawHashes,
    promptInjectionDetected: injectionScan.detected,
    promptInjectionReasons: injectionScan.reasons,
    vipImpersonated,
    thirdPartyEspDetected,
    ruleHits,
  };
}

/**
 * Generates a complete, deterministic rule-based TriageReport locally (zero Gemini API calls).
 * Used when Gemini quota is exhausted (HTTP 429 / 5 RPM / 20 RPD / 200K TPM) or upstream AI is unavailable.
 */
export function buildRuleBasedFallbackReport(params: {
  headers: string;
  body: string;
  fileName?: string;
  hasScreenshot?: boolean;
  orgContext: OrganizationContext;
  quotaExhausted: QuotaExhaustedReason;
  quotaMessage: string;
  retryAfterSeconds?: number;
  analysisMode?: AnalysisMode;
}): TriageReport {
  const { headers, body, fileName, hasScreenshot, orgContext } = params;
  const pre = runLocalPreExtraction(headers, body, orgContext);

  const fromEmail = extractEmailAddress(pre.fromAddress);
  const replyToEmail = extractEmailAddress(pre.replyToAddress);
  const returnPathEmail = extractEmailAddress(pre.returnPath);

  const fromDomain = extractDomainFromEmail(fromEmail);
  const replyToDomain = extractDomainFromEmail(replyToEmail);
  const returnPathDomain = extractDomainFromEmail(returnPathEmail);

  const combinedText = `${pre.subject}\n${body}`.toLowerCase();
  const brandRoot = extractBrandRoot(orgContext.companyDomain);

  // Rule scoring
  let maliciousScore = 0;
  let becScore = 0;
  let spamScore = 0;

  const anomalies: string[] = [];
  const rationale: string[] = [];
  const iocs: ExtractedIoC[] = [];

  // 1. Prompt injection evasion
  if (pre.promptInjectionDetected) {
    maliciousScore += 45;
    anomalies.push(
      `Active prompt-injection evasion indicator detected: ${pre.promptInjectionReasons.join('; ')}`
    );
  }

  // 2. Authentication checks
  if (pre.dmarc === 'FAIL') {
    maliciousScore += 35;
    anomalies.push(`DMARC failed for claimed sender domain (${fromDomain || 'unknown'}).`);
  }
  if (pre.spf === 'FAIL') {
    maliciousScore += 25;
    anomalies.push(`SPF failed for envelope sender (${returnPathDomain || fromDomain || 'unknown'}).`);
  } else if (pre.spf === 'SOFTFAIL') {
    maliciousScore += 10;
    anomalies.push('SPF returned SOFTFAIL.');
  }
  if (pre.dkim === 'FAIL') {
    maliciousScore += 20;
    anomalies.push('DKIM cryptographic signature verification failed.');
  }

  // 3. Header alignment & Third-Party ESP calibration
  let alignmentStatus: TriageReport['authForensics']['alignmentStatus'] = 'INCOMPLETE';
  let alignmentDetails = 'Insufficient SMTP headers supplied to verify full header alignment.';
  let thirdPartyMailerNote = '';

  if (fromDomain) {
    const replyMismatch = Boolean(replyToDomain && !isSameOrSubdomain(replyToDomain, fromDomain));
    const returnMismatch = Boolean(returnPathDomain && !isSameOrSubdomain(returnPathDomain, fromDomain));

    if (replyMismatch) {
      alignmentStatus = 'MISMATCH';
      alignmentDetails = `From domain (${fromDomain}) does not match Reply-To domain (${replyToDomain}), indicating replies are redirected off-domain.`;
      anomalies.push(`Reply-To redirection mismatch: From ${fromDomain} vs Reply-To ${replyToDomain}.`);
      maliciousScore += 20;
      becScore += 25;
    } else if (returnMismatch && pre.thirdPartyEspDetected && (pre.dkim === 'PASS' || pre.dmarc === 'PASS')) {
      alignmentStatus = 'THIRD_PARTY_RELAY';
      alignmentDetails = `Return-Path routes through recognized third-party ESP (${pre.thirdPartyEspDetected}) while DKIM/DMARC validate ${fromDomain}.`;
      thirdPartyMailerNote = `Recognized third-party email service provider (${pre.thirdPartyEspDetected}) detected in Return-Path with passing authentication; calibrated to avoid false-positive alerting.`;
    } else if (returnMismatch) {
      alignmentStatus = 'MISMATCH';
      alignmentDetails = `From domain (${fromDomain}) differs from Return-Path domain (${returnPathDomain}) without verified ESP alignment.`;
      anomalies.push(`Envelope Return-Path mismatch: From ${fromDomain} vs Return-Path ${returnPathDomain}.`);
      maliciousScore += 15;
    } else {
      alignmentStatus = 'ALIGNED';
      alignmentDetails = `From (${fromDomain}), Reply-To, and Return-Path headers are aligned.`;
    }
  }

  // 4. Credential harvesting / phishing lure & URL inspection
  const credKeywords =
    /\b(password\s+expir|verify\s+session|keep\s+same\s+password|mailbox\s+suspension|re-?validate.*credentials|sso|microsoft\s*365|office\s*365|okta\s+verify|vpn\s+token|account\s+suspended|urgent\s+login)\b/i;
  const hasCredLure = credKeywords.test(combinedText);
  if (hasCredLure) {
    maliciousScore += 20;
    anomalies.push('Urgent credential-verification or password-expiry lure detected in email body.');
  }

  const hasOpenRedirect = pre.rawUrls.some((u) => /[?&](redirect|url|next|target|return)=https?%3A|[?&](redirect|url|next|target|return)=https?:\/\//i.test(u));
  if (hasOpenRedirect) {
    maliciousScore += 25;
    anomalies.push('Chained open-redirect parameter detected inside embedded URL.');
  }

  const hasRawIpUrl = pre.rawUrls.some((u) => /^https?:\/\/\d{1,3}(\.\d{1,3}){3}/i.test(u));
  if (hasRawIpUrl) {
    maliciousScore += 30;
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
      anomalies.push(`Brand lookalike / typosquatted domain detected: ${dom} (imitates ${orgContext.companyDomain}).`);
    } else if (isSuspiciousTld && !isEsp) {
      maliciousScore += 15;
      anomalies.push(`High-risk TLD domain observed: ${dom}.`);
    }
  }

  // 5. BEC / Executive Impersonation rules
  const becLureKeywords =
    /\b(gift\s*card|apple\s+gift|visa\s+gift|wire\s+transfer|bank\s+details|routing\s+number|direct\s+deposit|payroll\s+change|w-?2\s+form|quick\s+(confidential\s+)?favor|can'?t\s+take\s+phone\s+calls|reply\s+by\s+email\s+only|scratch\s+off|redemption\s+code|keep\s+this\s+confidential|reimbursement\s+voucher)\b/i;
  const hasBecLure = becLureKeywords.test(combinedText);

  if (pre.vipImpersonated) {
    becScore += 45;
    anomalies.push(
      `Possible VIP executive impersonation: "${pre.vipImpersonated}" referenced from external/unaligned sender (${fromEmail || 'unknown'}).`
    );
  }
  if (hasBecLure) {
    becScore += 40;
    anomalies.push('Business Email Compromise (BEC) financial/secrecy lure detected (gift cards, wire/payroll request, or out-of-band secrecy).');
  }
  if (FREE_WEBMAIL_DOMAINS.has(fromDomain) && (pre.vipImpersonated || hasBecLure)) {
    becScore += 20;
    anomalies.push(`Free webmail provider (${fromDomain}) used for an executive or finance-targeted request.`);
  }

  // 6. Spam indicators
  if (/\b(unsubscribe|limited\s+time\s+offer|act\s+now|free\s+trial|promotional|click\s+here\s+to\s+claim)\b/i.test(combinedText) && maliciousScore < 20 && becScore < 20) {
    spamScore += 35;
  }

  // 7. Build defanged IoC list
  for (const url of pre.rawUrls) {
    const isIpUrl = /^https?:\/\/\d{1,3}(\.\d{1,3}){3}/i.test(url);
    const hasRedir = /[?&](redirect|url|next|target)=/i.test(url);
    const urlIsLookalike = lookalikeDomains.some((d) => url.toLowerCase().includes(d));
    const severity = isIpUrl || urlIsLookalike || hasRedir ? 'HIGH' : maliciousScore >= 40 ? 'MEDIUM' : 'INFO';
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

  for (const ip of pre.rawIps) {
    iocs.push({
      type: 'IP',
      value: defangIoCValue(ip, 'IP'),
      riskReason: defangNarrativeText(
        maliciousScore >= 40
          ? 'Originating or embedded IPv4 address associated with suspicious delivery infrastructure.'
          : 'Originating relay IPv4 address extracted from SMTP headers.'
      ),
      severity: maliciousScore >= 40 ? 'HIGH' : 'INFO',
    });
  }

  for (const hash of pre.rawHashes) {
    iocs.push({
      type: 'FILE_HASH',
      value: hash,
      riskReason: 'Hexadecimal file hash extracted from email content.',
      severity: 'MEDIUM',
    });
  }

  // 8. Final Verdict & MITRE ATT&CK Classification
  let verdict: VerdictType = 'BENIGN';
  let confidenceScore = 76;
  let mitreAttack = {
    techniqueId: 'N/A',
    techniqueName: 'No Malicious Technique Identified',
    tactic: 'None',
  };
  let recommendedAction = 'Close as Benign — No Containment Required';

  if (maliciousScore >= 45 && maliciousScore >= becScore) {
    verdict = 'MALICIOUS';
    confidenceScore = Math.min(95, 65 + Math.round(maliciousScore * 0.3));
    mitreAttack = {
      techniqueId: pre.rawUrls.length > 0 ? 'T1566.002' : 'T1566',
      techniqueName:
        pre.rawUrls.length > 0 ? 'Spearphishing Link' : 'Phishing',
      tactic: 'Initial Access',
    };
    recommendedAction = 'Purge Tenant-Wide, Block Domains/IPs & Reset Compromised Sessions';
  } else if (becScore >= 45) {
    verdict = 'SUSPICIOUS_BEC';
    confidenceScore = Math.min(92, 62 + Math.round(becScore * 0.3));
    mitreAttack = {
      techniqueId: 'T1656',
      techniqueName: 'Impersonation (Business Email Compromise)',
      tactic: 'Defense Evasion / Initial Access',
    };
    recommendedAction = 'Quarantine Message, Warn Target User & Verify Out-of-Band with Executive';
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
  } else {
    verdict = 'BENIGN';
    confidenceScore =
      pre.dkim === 'PASS' && pre.dmarc === 'PASS' ? 84 : 68;
    recommendedAction =
      'Close Ticket as Legitimate Vendor/Business Communication';
  }

  // 9. Executive Rationale (2-3 crisp bullets)
  if (verdict === 'MALICIOUS') {
    rationale.push(
      `Local forensic rules flagged high-confidence phishing indicators including ${
        lookalikeDomains.length > 0
          ? `lookalike domain impersonation (${lookalikeDomains[0]})`
          : pre.dmarc === 'FAIL' || pre.spf === 'FAIL'
            ? 'SMTP authentication failures (SPF/DMARC)'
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
      pre.vipImpersonated
        ? `External or unaligned message impersonates protected VIP ${pre.vipImpersonated} targeting the ${orgContext.targetDepartment} department.`
        : `Header alignment anomalies and social-engineering cues targeting ${orgContext.targetDepartment} indicate suspected BEC activity.`
    );
    if (hasBecLure) {
      rationale.push(
        'Body contains classic BEC urgency/secrecy lures (gift cards, confidential favor, or out-of-band financial action) despite passing free-webmail SPF/DKIM.'
      );
    }
  } else if (verdict === 'BENIGN') {
    rationale.push(
      thirdPartyMailerNote
        ? `Authentication checks (DKIM=${pre.dkim}, DMARC=${pre.dmarc}) passed for ${fromDomain || 'the sender'}, and Return-Path routing through ${pre.thirdPartyEspDetected} matches standard third-party ESP behavior.`
        : `No malicious URLs, typosquatted domains, or executive impersonation lures were detected by deterministic local rules (SPF=${pre.spf}, DKIM=${pre.dkim}, DMARC=${pre.dmarc}).`
    );
    rationale.push(
      'Because Gemini AI quota is currently unavailable, confirm vendor legitimacy manually if any unexpected payment or login action is requested.'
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
  }

  // 10. SIEM Hunt Queries (RAW non-defanged values)
  const siemQueries = buildLocalSiemQueries({
    fromEmail,
    replyToEmail,
    originatingIp: pre.originatingIp,
    domains: pre.rawDomains,
    urls: pre.rawUrls,
  });

  // 11. Tailored Remediation & Eradication Playbook (how to resolve & remove the threat)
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
        `Search and soft-delete all delivered copies matching sender ${fromEmail || 'unknown'} or subject "${safeSubjectTerm}" across ${orgContext.companyDomain} mailboxes to stop additional employees from clicking.`
      ),
      owner: 'Messaging / SOC Tier-2',
      commandOrRule: `New-ComplianceSearch -Name "PhishPurge_$(Get-Date -Format yyyyMMdd)" -ExchangeLocation All -ContentMatchQuery '(Subject:"${safeSubjectTerm}"${fromEmail ? ` OR From:"${fromEmail}"` : ''})'\nStart-ComplianceSearch -Identity "PhishPurge_$(Get-Date -Format yyyyMMdd)"\n# After completion:\nNew-ComplianceSearchAction -SearchName "PhishPurge_$(Get-Date -Format yyyyMMdd)" -Purge -PurgeType SoftDelete`,
    });

    remediationPlaybook.push({
      phase: 'ERADICATE',
      title: 'Block Malicious Domains, URLs & Originating Relay IP',
      action: defangNarrativeText(
        `Add ${primaryBlockDomains.length > 0 ? primaryBlockDomains.join(', ') : 'the malicious sender domain'}${pre.originatingIp ? ` and relay IP ${pre.originatingIp}` : ''} to your Email Gateway Tenant Block List, Web Proxy/DNS sinkhole, and EDR network indicators.`
      ),
      owner: 'SOC Tier-2 / Network Sec',
      commandOrRule:
        primaryBlockDomains.length > 0
          ? `New-TenantAllowBlockListItems -ListType Sender -Block -Entries ${primaryBlockDomains.map((d) => `"${d}"`).join(',')} -Notes "Confirmed phishing campaign (${mitreAttack.techniqueId})"`
          : undefined,
    });

    remediationPlaybook.push({
      phase: 'RECOVER',
      title: 'Revoke Active Sessions, Reset Credentials & Audit Mailbox Rules',
      action: defangNarrativeText(
        `Identify every user who clicked embedded links via the SIEM Web/UrlInfo hunt query. Immediately revoke active SSO/M365 refresh tokens, force password + MFA re-enrollment, and inspect Exchange inbox forwarding rules for attacker persistence.`
      ),
      owner: 'IAM / Incident Response',
      commandOrRule: `# Replace <user@domain> with impacted employee UPN\nRevoke-MgUserSignInSession -UserId "<impacted_user@${orgContext.companyDomain}>"\nGet-InboxRule -Mailbox "<impacted_user@${orgContext.companyDomain}>" | Where-Object { $_.ForwardTo -or $_.RedirectTo -or $_.DeleteMessage }`,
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
      commandOrRule: fromEmail
        ? `New-TenantAllowBlockListItems -ListType Sender -Block -Entries "${fromEmail}"${replyToEmail && replyToEmail !== fromEmail ? `,"${replyToEmail}"` : ''} -Notes "BEC VIP impersonation (${pre.vipImpersonated || orgContext.targetDepartment})"`
        : undefined,
    });

    remediationPlaybook.push({
      phase: 'ERADICATE',
      title: 'Verify Out-of-Band & Block Impersonation Reply-To Address',
      action: defangNarrativeText(
        `Confirm via known internal phone/Slack with ${pre.vipImpersonated || 'the named executive'} that they never sent this request. Block both the free-webmail sender and any off-domain Reply-To address in the Secure Email Gateway.`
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
        `Message passed authentication checks${pre.thirdPartyEspDetected ? ` (authorized third-party ESP: ${pre.thirdPartyEspDetected})` : ''} with no malicious indicators. Release from quarantine if held and notify the reporting employee.`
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

  // 12. Employee Response Draft
  const employeeDraft =
    verdict === 'MALICIOUS'
      ? {
          subject: `Security Alert: Confirmed Phishing Attempt — ${pre.subject || fileName || 'Reported Email'}`,
          body: `Hi there,\n\nThank you for reporting this email to the Security Operations Center. Our analysis confirmed it is a malicious phishing attempt designed to harvest credentials.\n\nWe have quarantined this message and initiated tenant-wide containment. Please delete the email if it is still in your inbox and do not click any links. If you entered your password or approved an MFA prompt, please notify IT Security immediately so we can reset your credentials and revoke active sessions.\n\nBest regards,\nSecurity Operations Center`,
        }
      : verdict === 'SUSPICIOUS_BEC'
        ? {
            subject: `Security Alert: Suspected Executive Impersonation (BEC) — ${pre.subject || 'Reported Email'}`,
            body: `Hi there,\n\nThank you for flagging this message. Our triage indicates this is a likely Business Email Compromise (BEC) impersonation attempt.\n\nPlease do not reply to the sender, purchase gift cards, or process any payment or account changes. Always verify unusual executive or financial requests through a known internal phone number or official corporate directory.\n\nBest regards,\nSecurity Operations Center`,
          }
        : {
            subject: `Update on Your Reported Email — ${pre.subject || 'Security Review Complete'}`,
            body: `Hi there,\n\nThank you for being proactive and reporting this message to the Security Operations Center. Our deterministic header and link review did not identify malicious phishing indicators or domain spoofing.\n\nIf you were expecting this communication, it appears safe to handle normally. As always, verify any unexpected billing or login requests directly through your bookmarked vendor portal.\n\nBest regards,\nSecurity Operations Center`,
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
    confidenceScore,
    mitreAttack,
    recommendedAction: defangNarrativeText(recommendedAction),
    promptInjectionDetected: pre.promptInjectionDetected,
    promptInjectionDetails: pre.promptInjectionDetected
      ? defangNarrativeText(
          `Active prompt-injection evasion attempt detected locally: ${pre.promptInjectionReasons.join('; ')}.`
        )
      : '',
    executiveRationale: rationale.slice(0, 3).map((r) => defangNarrativeText(r)),
    groundingSummary:
      'Live Google Search Grounding was skipped while operating in Local Rule-Based Fallback Mode. Verify unfamiliar sender domains against official corporate records when AI quota resumes.',
    groundingSources: [],
    authForensics: {
      spf: pre.spf,
      dkim: pre.dkim,
      dmarc: pre.dmarc,
      fromAddress: defangNarrativeText(pre.fromAddress),
      replyToAddress: defangNarrativeText(pre.replyToAddress),
      returnPath: defangNarrativeText(pre.returnPath),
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
