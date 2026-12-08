import type { SiemQueries } from '../types/triage.ts';

export const SIEM_REVIEW_BANNER =
  '// UNEXECUTED ANALYST HUNTING GUIDANCE — REVIEW & VALIDATE SCOPE BEFORE RUNNING IN PRODUCTION SIEM';

export interface SiemQueryInputs {
  fromEmail?: string;
  replyToEmail?: string;
  returnPathEmail?: string;
  subject?: string;
  messageId?: string;
  originatingIp?: string;
  ipv4s?: string[];
  ipv6s?: string[];
  domains?: string[];
  urls?: string[];
  sha256Hashes?: string[];
}

/**
 * Un-defangs an IOC strictly for raw SIEM log queries (never for prose display).
 */
export function undefangForSiem(value: string): string {
  return value
    .trim()
    .replace(/^hxxps(?:\[:\]|:)\/\//i, 'https://')
    .replace(/^hxxp(?:\[:\]|:)\/\//i, 'http://')
    .replace(/^fxp(?:\[:\]|:)\/\//i, 'ftp://')
    .replace(/\[\.\]/g, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[@\]/g, '@');
}

/**
 * Escapes untrusted values for safe inclusion inside Splunk SPL double-quoted string literals.
 * Strips control characters, newlines, and SPL command/subsearch injection tokens (|, [, ], `, $).
 */
export function escapeSplunkLiteral(raw: string, maxLen = 180): string {
  return undefangForSiem(raw)
    .replace(/[\r\n\t\x00-\x1F\x7F]/g, ' ')
    .replace(/[|[\]`$]/g, '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

/**
 * Escapes untrusted values for safe inclusion inside Microsoft Sentinel KQL single-quoted literals.
 * Strips control characters, newlines, and statement terminators outside string bounds.
 */
export function escapeKqlLiteral(raw: string, maxLen = 180): string {
  return undefangForSiem(raw)
    .replace(/[\r\n\t\x00-\x1F\x7F]/g, ' ')
    .replace(/[;|]/g, ' ')
    .replace(/'/g, "''")
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

/**
 * Escapes untrusted values for safe inclusion inside Wazuh / OpenSearch Lucene quoted queries.
 * Escapes backslashes, double quotes, and strips control/query-breakout operators.
 */
export function escapeLuceneLiteral(raw: string, maxLen = 180): string {
  return undefangForSiem(raw)
    .replace(/[\r\n\t\x00-\x1F\x7F]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/[()[\]{}^~]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

/**
 * Extracts clean, injection-safe campaign keyword tokens from an email Subject for
 * cross-mailbox similar-campaign hunting (ignores stop words & symbols).
 */
function extractCampaignSubjectTokens(subject: string | undefined): string[] {
  if (!subject) return [];
  const stopWords = new Set([
    'the',
    'and',
    'for',
    'your',
    'this',
    'that',
    'with',
    'from',
    'have',
    'please',
    'action',
    'required',
    'notice',
    'update',
    're',
    'fw',
    'fwd',
  ]);
  const tokens = subject
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, ' ')
    .split(/\s+/)
    .filter((w) => w.length >= 4 && !stopWords.has(w));
  return Array.from(new Set(tokens)).slice(0, 4);
}

function dedupeClean(values: Array<string | undefined | null>, maxItems: number): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of values) {
    if (!raw || typeof raw !== 'string') continue;
    const cleaned = undefangForSiem(raw).trim();
    if (!cleaned || cleaned.toLowerCase() === 'not specified' || cleaned.toLowerCase() === 'not found in headers') {
      continue;
    }
    const key = cleaned.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(cleaned);
    }
    if (out.length >= maxItems) break;
  }
  return out;
}

/**
 * Deterministically builds syntax-valid, query-injection-safe hunting queries for
 * Splunk SPL, Microsoft Sentinel KQL, and Wazuh / OpenSearch covering:
 * - Sender addresses (From, Reply-To, Return-Path)
 * - Domains & URLs
 * - IPv4 & IPv6 addresses
 * - Subject & Message-ID
 * - Attachment / file SHA-256 hashes
 * - Similar-campaign hunting across 14–30 day lookbacks
 *
 * All indicators are intentionally RAW (un-defanged) inside query blocks and every block
 * carries an explicit unexecuted analyst review banner.
 */
export function buildDeterministicSiemQueries(inputs: SiemQueryInputs): SiemQueries {
  const senders = dedupeClean(
    [inputs.fromEmail, inputs.replyToEmail, inputs.returnPathEmail],
    5
  );
  const domains = dedupeClean(inputs.domains ?? [], 6);
  const urls = dedupeClean(inputs.urls ?? [], 4);
  const ipv4s = dedupeClean(
    [
      ...(inputs.ipv4s ?? []),
      inputs.originatingIp && !inputs.originatingIp.includes(':') ? inputs.originatingIp : undefined,
    ],
    5
  );
  const ipv6s = dedupeClean(
    [
      ...(inputs.ipv6s ?? []),
      inputs.originatingIp && inputs.originatingIp.includes(':') ? inputs.originatingIp : undefined,
    ],
    4
  );
  const allIps = [...ipv4s, ...ipv6s];
  const hashes = dedupeClean(inputs.sha256Hashes ?? [], 5).filter((h) =>
    /^[a-f0-9]{64}$/i.test(h)
  );

  const safeSubjectSplunk = inputs.subject ? escapeSplunkLiteral(inputs.subject, 100) : '';
  const safeSubjectKql = inputs.subject ? escapeKqlLiteral(inputs.subject, 100) : '';
  const safeSubjectLucene = inputs.subject ? escapeLuceneLiteral(inputs.subject, 100) : '';

  const safeMsgIdSplunk =
    inputs.messageId && inputs.messageId !== 'Not specified'
      ? escapeSplunkLiteral(inputs.messageId, 140)
      : '';
  const safeMsgIdKql =
    inputs.messageId && inputs.messageId !== 'Not specified'
      ? escapeKqlLiteral(inputs.messageId, 140)
      : '';
  const safeMsgIdLucene =
    inputs.messageId && inputs.messageId !== 'Not specified'
      ? escapeLuceneLiteral(inputs.messageId, 140)
      : '';

  const campaignTokens = extractCampaignSubjectTokens(inputs.subject);

  // =========================================================================
  // 1. SPLUNK SPL (CIM Email + Web Datamodels + Similar-Campaign Hunt)
  // =========================================================================
  const splunkEmailClauses: string[] = [];
  for (const s of senders) {
    splunkEmailClauses.push(`All_Email.src_user="${escapeSplunkLiteral(s)}"`);
  }
  for (const d of domains) {
    splunkEmailClauses.push(`All_Email.src_user="*@${escapeSplunkLiteral(d)}"`);
  }
  for (const ip of allIps) {
    splunkEmailClauses.push(`All_Email.src="${escapeSplunkLiteral(ip)}"`);
  }
  if (safeSubjectSplunk) {
    splunkEmailClauses.push(`All_Email.subject="*${safeSubjectSplunk}*"`);
  }
  if (safeMsgIdSplunk) {
    splunkEmailClauses.push(`All_Email.message_id="${safeMsgIdSplunk}"`);
  }
  for (const h of hashes) {
    splunkEmailClauses.push(`All_Email.file_hash="${escapeSplunkLiteral(h)}"`);
  }

  const splunkPrimary = [
    SIEM_REVIEW_BANNER,
    '// 1) Exact Indicator Email Delivery Hunt (CIM Email Datamodel — 7d lookback)',
    `| tstats summariesonly=t count values(All_Email.recipient) as recipients values(All_Email.subject) as subjects values(All_Email.message_id) as msg_ids from datamodel=Email where earliest=-7d (${splunkEmailClauses.length > 0 ? splunkEmailClauses.join(' OR ') : 'All_Email.action=*'}) by All_Email.src_user All_Email.src _time span=1h`,
    '| sort -count',
  ].join('\n');

  const splunkWebClauses: string[] = [];
  for (const u of urls) {
    splunkWebClauses.push(`Web.url="${escapeSplunkLiteral(u, 220)}"`);
  }
  for (const d of domains) {
    splunkWebClauses.push(`Web.url="*${escapeSplunkLiteral(d)}*"`);
  }
  for (const ip of allIps) {
    splunkWebClauses.push(`Web.dest="${escapeSplunkLiteral(ip)}"`);
  }
  const splunkWeb =
    splunkWebClauses.length > 0
      ? [
          '',
          '// 2) Web Proxy / Click-Through Exposure Hunt (CIM Web Datamodel — 7d lookback)',
          `| tstats summariesonly=t count values(Web.user) as users values(Web.url) as urls from datamodel=Web where earliest=-7d (${splunkWebClauses.join(' OR ')}) by Web.src Web.dest _time span=1h`,
          '| sort -count',
        ].join('\n')
      : '';

  const splunkCampaignClauses: string[] = [];
  for (const tok of campaignTokens) {
    splunkCampaignClauses.push(`All_Email.subject="*${escapeSplunkLiteral(tok)}*"`);
  }
  for (const d of domains.slice(0, 3)) {
    const rootLabel = d.split('.')[0];
    if (rootLabel && rootLabel.length >= 4) {
      splunkCampaignClauses.push(`All_Email.src_user="*${escapeSplunkLiteral(rootLabel)}*"`);
    }
  }
  for (const ip of allIps.slice(0, 2)) {
    splunkCampaignClauses.push(`All_Email.src="${escapeSplunkLiteral(ip)}"`);
  }
  const splunkCampaign = [
    '',
    '// 3) Similar-Campaign / Wave Correlation Hunt (14d lookback)',
    `| tstats summariesonly=t dc(All_Email.recipient) as unique_recipients count values(All_Email.subject) as subjects from datamodel=Email where earliest=-14d (${splunkCampaignClauses.length > 0 ? splunkCampaignClauses.join(' OR ') : 'All_Email.action="delivered"'}) by All_Email.src_user All_Email.src`,
    '| where unique_recipients >= 2',
    '| sort -unique_recipients',
  ].join('\n');

  const splunkSpl = `${splunkPrimary}${splunkWeb}${splunkCampaign}`;

  // =========================================================================
  // 2. MICROSOFT SENTINEL / DEFENDER KQL
  // =========================================================================
  const kqlEmailClauses: string[] = [];
  if (senders.length > 0) {
    const list = senders.map((s) => `'${escapeKqlLiteral(s)}'`).join(', ');
    kqlEmailClauses.push(`SenderFromAddress in~ (${list})`);
  }
  if (domains.length > 0) {
    const list = domains.map((d) => `'${escapeKqlLiteral(d)}'`).join(', ');
    kqlEmailClauses.push(`SenderFromDomain in~ (${list})`);
  }
  if (ipv4s.length > 0) {
    const list = ipv4s.map((ip) => `'${escapeKqlLiteral(ip)}'`).join(', ');
    kqlEmailClauses.push(`SenderIPv4 in (${list})`);
  }
  if (ipv6s.length > 0) {
    const list = ipv6s.map((ip) => `'${escapeKqlLiteral(ip)}'`).join(', ');
    kqlEmailClauses.push(`SenderIPv6 in~ (${list})`);
  }
  if (safeSubjectKql) {
    kqlEmailClauses.push(`Subject contains '${safeSubjectKql}'`);
  }
  if (safeMsgIdKql) {
    kqlEmailClauses.push(`InternetMessageId =~ '${safeMsgIdKql}'`);
  }

  const kqlPrimary = [
    SIEM_REVIEW_BANNER,
    '// 1) Exact Indicator Email Events Hunt (Microsoft Defender / Sentinel)',
    'EmailEvents',
    '| where Timestamp > ago(7d)',
    `| where ${kqlEmailClauses.length > 0 ? kqlEmailClauses.join(' or ') : 'isnotempty(SenderFromAddress)'}`,
    '| project Timestamp, NetworkMessageId, InternetMessageId, RecipientEmailAddress, SenderFromAddress, SenderFromDomain, SenderIPv4, SenderIPv6, Subject, DeliveryAction, ThreatTypes',
    '| sort by Timestamp desc',
  ].join('\n');

  const kqlUrlClauses: string[] = [];
  if (domains.length > 0) {
    kqlUrlClauses.push(
      `UrlDomain in~ (${domains.map((d) => `'${escapeKqlLiteral(d)}'`).join(', ')})`
    );
  }
  if (urls.length > 0) {
    kqlUrlClauses.push(
      `Url in~ (${urls.map((u) => `'${escapeKqlLiteral(u, 220)}'`).join(', ')})`
    );
  }
  const kqlUrlSection =
    kqlUrlClauses.length > 0
      ? [
          '',
          '// 2) URL & Click-Through Exposure Hunt',
          'EmailUrlInfo',
          '| where Timestamp > ago(7d)',
          `| where ${kqlUrlClauses.join(' or ')}`,
          '| join kind=inner (EmailEvents | where Timestamp > ago(7d)) on NetworkMessageId',
          '| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, Url, UrlDomain, DeliveryAction',
        ].join('\n')
      : '';

  const kqlHashSection =
    hashes.length > 0
      ? [
          '',
          '// 3) Attachment SHA-256 Exposure Hunt',
          'EmailAttachmentInfo',
          '| where Timestamp > ago(7d)',
          `| where SHA256 in~ (${hashes.map((h) => `'${escapeKqlLiteral(h)}'`).join(', ')})`,
          '| project Timestamp, NetworkMessageId, RecipientEmailAddress, FileName, FileType, SHA256',
        ].join('\n')
      : '';

  const kqlCampaignClauses: string[] = [];
  if (campaignTokens.length > 0) {
    kqlCampaignClauses.push(
      `Subject has_any (${campaignTokens.map((t) => `'${escapeKqlLiteral(t)}'`).join(', ')})`
    );
  }
  if (domains.length > 0) {
    kqlCampaignClauses.push(
      `SenderFromDomain in~ (${domains.map((d) => `'${escapeKqlLiteral(d)}'`).join(', ')})`
    );
  }
  if (ipv4s.length > 0) {
    kqlCampaignClauses.push(
      `SenderIPv4 in (${ipv4s.map((ip) => `'${escapeKqlLiteral(ip)}'`).join(', ')})`
    );
  }
  const kqlCampaignSection = [
    '',
    '// 4) Similar-Campaign / Lookalike Wave Hunt (14d lookback)',
    'EmailEvents',
    '| where Timestamp > ago(14d)',
    `| where ${kqlCampaignClauses.length > 0 ? kqlCampaignClauses.join(' or ') : 'EmailDirection == "Inbound"'}`,
    '| summarize Recipients=dcount(RecipientEmailAddress), Subjects=make_set(Subject, 10), SampleSenders=make_set(SenderFromAddress, 10) by SenderFromDomain, SenderIPv4',
    '| where Recipients >= 2',
    '| sort by Recipients desc',
  ].join('\n');

  const sentinelKql = `${kqlPrimary}${kqlUrlSection}${kqlHashSection}${kqlCampaignSection}`;

  // =========================================================================
  // 3. WAZUH / OPENSEARCH (Lucene Query Syntax)
  // =========================================================================
  const wazuhClauses: string[] = [];
  for (const s of senders) {
    wazuhClauses.push(`data.mail.from:"${escapeLuceneLiteral(s)}"`);
  }
  for (const d of domains) {
    const safeDom = escapeLuceneLiteral(d);
    wazuhClauses.push(`data.url:"${safeDom}" OR data.dns.question.name:"${safeDom}"`);
  }
  for (const u of urls) {
    wazuhClauses.push(`data.url:"${escapeLuceneLiteral(u, 220)}"`);
  }
  for (const ip of allIps) {
    const safeIp = escapeLuceneLiteral(ip);
    wazuhClauses.push(`data.srcip:"${safeIp}" OR data.dstip:"${safeIp}"`);
  }
  if (safeSubjectLucene) {
    wazuhClauses.push(`data.mail.subject:"${safeSubjectLucene}"`);
  }
  if (safeMsgIdLucene) {
    wazuhClauses.push(`data.mail.message_id:"${safeMsgIdLucene}"`);
  }
  for (const h of hashes) {
    wazuhClauses.push(`syscheck.sha256_after:"${escapeLuceneLiteral(h)}"`);
  }

  const wazuhCampaignTerms = campaignTokens.map(
    (t) => `data.mail.subject:"${escapeLuceneLiteral(t)}"`
  );

  const wazuhOpenSearch = [
    SIEM_REVIEW_BANNER,
    '// 1) Exact Indicator Mail / Proxy / DNS / File-Hash Hunt',
    `(rule.groups:("mail" OR "email" OR "web" OR "proxy" OR "dns" OR "syscheck")) AND (${wazuhClauses.length > 0 ? wazuhClauses.join(' OR ') : 'data.mail.from:*'})`,
    '',
    '// 2) Similar-Campaign Subject & Relay Correlation Hunt',
    `(rule.groups:("mail" OR "email")) AND (${wazuhCampaignTerms.length > 0 ? wazuhCampaignTerms.join(' OR ') : domains.length > 0 ? `data.mail.from:"${escapeLuceneLiteral(domains[0])}"` : 'data.mail.subject:*'})`,
  ].join('\n');

  return {
    splunkSpl,
    sentinelKql,
    wazuhOpenSearch,
  };
}
