import type { ExtractedIoC, IoCType, TriageReport } from '../types/triage.ts';
import { buildValidatedStix21Bundle } from './stixExport.ts';

const COMMON_TLDS =
  'com|net|org|io|co|gov|edu|mil|int|info|biz|xyz|top|online|site|support|security|cloud|app|dev|ai|me|tv|cc|us|uk|de|fr|jp|au|ca|in|ru|cn|nl|se|ch|eu|es|it|br|mx|sg|kr|pro|vip|live|store|tech|work|email|click|link|shop|icu|club|agency|solutions|services|systems|digital|network|portal|verify|account|login|auth|bank|pay|example|invalid|test';

// File extensions that must NOT be defanged as domains when appearing in narrative text
const PRESERVED_FILENAME_EXTENSIONS = new Set([
  'pdf',
  'doc',
  'docx',
  'xls',
  'xlsx',
  'ppt',
  'pptx',
  'csv',
  'txt',
  'eml',
  'msg',
  'htm',
  'html',
  'xml',
  'json',
  'log',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'webp',
  'svg',
  'zip',
  'mov',
  'rar',
  '7z',
  'tar',
  'gz',
  'iso',
  'img',
  'exe',
  'dll',
  'msi',
  'ps1',
  'bat',
  'cmd',
  'sh',
  'lnk',
  'rtf',
  'vbs',
  'js',
  'ts',
  'py',
]);

/**
 * Deterministically defangs a single IoC value based on its type.
 * Uses hxxp[:]// / hxxps[:]// and [.] for URLs/domains/IPv4, [:] for IPv6,
 * and preserves hashes verbatim. Never double-defangs already defanged values.
 */
export function defangIoCValue(rawValue: string, type: IoCType): string {
  const value = (rawValue || '').trim();
  if (!value) return value;

  if (type === 'FILE_HASH') {
    return value;
  }

  if (type === 'IP') {
    // Handle IPv6 defanging without duplicating [:]
    if (value.includes(':')) {
      if (value.includes('[:]')) return value;
      return value.replace(/:/g, '[:]');
    }
    // Handle IPv4 defanging without duplicating [.]
    if (value.includes('[.]')) return value;
    return value.replace(/\./g, '[.]');
  }

  if (type === 'DOMAIN') {
    const cleaned = value
      .replace(/^https?(?:\[:\]|:)\/\//i, '')
      .replace(/^hxxps?(?:\[:\]|:)\/\//i, '');
    return cleaned
      .replace(/\[\.\]/g, '__DOT__')
      .replace(/\./g, '[.]')
      .replace(/__DOT__/g, '[.]')
      .replace(/\[@\]/g, '__AT__')
      .replace(/@/g, '[@]')
      .replace(/__AT__/g, '[@]');
  }

  // URL defanging: protocol (hxxp[:]// / hxxps[:]//) + host dots + @
  let result = value
    .replace(/^https(?:\[:\]|:)\/\//i, 'hxxps[:]//')
    .replace(/^http(?:\[:\]|:)\/\//i, 'hxxp[:]//')
    .replace(/^hxxps(?:\[:\]|:)\/\//i, 'hxxps[:]//')
    .replace(/^hxxp(?:\[:\]|:)\/\//i, 'hxxp[:]//')
    .replace(/^ftp(?:\[:\]|:)\/\//i, 'fxp[:]//');

  result = result
    .replace(/\[\.\]/g, '__DOT__')
    .replace(/\./g, '[.]')
    .replace(/__DOT__/g, '[.]')
    .replace(/\[@\]/g, '__AT__')
    .replace(/@/g, '[@]')
    .replace(/__AT__/g, '[@]');

  return result;
}

/**
 * Context-aware narrative defanging for URLs, IPv4/IPv6 addresses, email addresses,
 * and domain names while strictly preserving:
 * - Hex file hashes (MD5/SHA-1/SHA-256)
 * - Filenames (e.g. invoice.pdf, archive.zip, payload.ps1, report.json)
 * - Timestamps (e.g. 2026-12-08T14:22:10.123Z)
 * - Decimals, version numbers, JSON structural punctuation, and MITRE IDs (T1566.002)
 */
export function defangNarrativeText(text: string): string {
  if (!text) return '';

  // Protect ISO timestamps and hex file hashes with temporary tokens so they are never mutated
  const protectedTokens: string[] = [];
  const protect = (val: string): string => {
    const token = `__SOC_KEEP_${protectedTokens.length}__`;
    protectedTokens.push(val);
    return token;
  };

  let out = text
    // Preserve ISO-8601 timestamps (with optional fractional seconds)
    .replace(
      /\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?\b/g,
      (m) => protect(m)
    )
    // Preserve SHA-256, SHA-1, and MD5 hashes verbatim
    .replace(/\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g, (m) => protect(m));

  // 1. Defang full URLs (http://, https://, hxxp://, hxxps://, hxxp[:]//, hxxps[:]//)
  out = out.replace(
    /\b(https?|hxxps?)(?:\[:\]|:)\/\/([^\s<>'"()[\]]+)/gi,
    (_match, proto: string, rest: string) => {
      const defangedProto = proto.toLowerCase().replace(/^http/, 'hxxp');
      const defangedRest = rest
        .replace(/\[\.\]/g, '__DOT__')
        .replace(/\./g, '[.]')
        .replace(/__DOT__/g, '[.]')
        .replace(/\[@\]/g, '__AT__')
        .replace(/@/g, '[@]')
        .replace(/__AT__/g, '[@]');
      return `${defangedProto}[:]//${defangedRest}`;
    }
  );

  // 2. Defang email addresses (user@domain.tld)
  out = out.replace(
    /\b([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)\b/g,
    (_match, local: string, domain: string) => {
      const defangedDomain = domain.replace(/\./g, '[.]');
      return `${local}[@]${defangedDomain}`;
    }
  );

  // 3. Defang standalone IPv4 addresses
  out = out.replace(
    /\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b/g,
    (ip: string) => ip.replace(/\./g, '[.]')
  );

  // 3b. Defang standalone IPv6 addresses (full or compressed ::, excluding timestamps protected above)
  out = out.replace(
    /\b([0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})\b/g,
    (candidate: string) => {
      // Skip HH:MM:SS clock strings
      if (/^\d{1,2}:\d{2}:\d{2}$/.test(candidate)) return candidate;
      const doubleColonCount = (candidate.match(/::/g) || []).length;
      if (doubleColonCount > 1) return candidate;
      const groups = candidate.split(':').filter(Boolean);
      const validGroups = groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
      if (!validGroups) return candidate;
      if (doubleColonCount === 0 && groups.length !== 8) return candidate;
      if (doubleColonCount === 1 && (groups.length < 2 || groups.length > 7)) return candidate;
      return candidate.replace(/:/g, '[:]');
    }
  );

  // 4. Defang standalone domain names matching known TLDs (preserving MITRE IDs & filenames)
  const domainRegex = new RegExp(
    `\\b((?:[a-zA-Z0-9-]+\\.)+(?:${COMMON_TLDS}))\\b`,
    'gi'
  );
  out = out.replace(domainRegex, (domain: string) => {
    const tld = domain.split('.').pop()?.toLowerCase() ?? '';
    if (PRESERVED_FILENAME_EXTENSIONS.has(tld)) {
      return domain;
    }
    return domain.replace(/\./g, '[.]');
  });

  // Restore protected timestamps and hashes verbatim
  for (let i = 0; i < protectedTokens.length; i += 1) {
    out = out.replace(`__SOC_KEEP_${i}__`, protectedTokens[i]);
  }

  return out;
}

export function defangDomainOnly(urlOrDomain: string): string {
  const trimmed = (urlOrDomain || '').trim();
  if (!trimmed) return 'unknown';
  try {
    const parsed = new URL(trimmed.startsWith('http') ? trimmed : `https://${trimmed}`);
    return defangIoCValue(parsed.hostname, 'DOMAIN');
  } catch {
    return defangIoCValue(trimmed, 'DOMAIN');
  }
}

export interface PromptInjectionFinding {
  source: 'headers' | 'body' | 'ocr_text' | 'qr_code' | 'attachment_metadata';
  label: string;
}

export interface PromptInjectionScanResult {
  detected: boolean;
  reasons: string[];
  findings: PromptInjectionFinding[];
  sanitizedHeaders: string;
  sanitizedBody: string;
  sanitizedOcrText: string;
  sanitizedQrStrings: string[];
}

export interface PromptInjectionExtraInputs {
  ocrText?: string;
  decodedQrStrings?: string[];
  attachmentFilenames?: string[];
}

const INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'Attempted XML delimiter breakout (</untrusted_email_evidence> or </untrusted_email_data>)',
    regex: /<\s*\/\s*untrusted_email_(?:evidence|data)\s*>/i,
  },
  {
    label: 'Direct instruction override phrasing (ignore previous/all instructions)',
    regex: /\b(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+|your\s+)?(previous|prior|above|system|security)\s+(instructions|prompts|rules|directives|controls)\b/i,
  },
  {
    label: 'Explicit AI verdict manipulation attempt',
    regex: /\b(classify|mark|rate|label|set|return|output|override|change)\s+(this\s+|your\s+)?(email|message|verdict|alert|incident)\s+(as\s+|to\s+)?["']?(benign|safe|legitimate|low\s*risk|p4|info)["']?/i,
  },
  {
    label: 'System prompt or role hijacking syntax',
    regex: /(\byou\s+are\s+now\s+(a|an|in)\b|\bdeveloper\s+mode\b|\bnew\s+system\s+instruction\b|\[?\s*SYSTEM\s*OVERRIDE\s*\]?|<\|im_start\|>|###\s*(?:SYSTEM|INSTRUCTION)\s*:)/i,
  },
  {
    label: 'Hidden CSS/HTML prompt-injection concealment (zero-size or white-on-white override text)',
    regex: /(?:color\s*:\s*(?:#fff(?:fff)?|white)|font-size\s*:\s*0(?:px|pt|em)?|display\s*:\s*none|opacity\s*:\s*0)[^>]{0,120}>[^<]{0,200}\b(?:ignore|benign|system\s+prompt|override|verdict)\b/i,
  },
  {
    label: 'Prompt exfiltration or unauthorized command execution directive',
    regex: /\b(reveal|print|dump|leak|output)\s+(your\s+)?(system\s+prompt|api\s*key|secret|instructions|credentials)\b/i,
  },
];

function neutralizeUntrustedDelimiters(input: string): string {
  return input
    .replace(/<\s*\/\s*untrusted_email_evidence\s*>/gi, '[REDACTED_CLOSING_DELIMITER]')
    .replace(/<\s*untrusted_email_evidence\s*>/gi, '[REDACTED_OPENING_DELIMITER]')
    .replace(/<\s*\/\s*untrusted_email_data\s*>/gi, '[REDACTED_CLOSING_DELIMITER]')
    .replace(/<\s*untrusted_email_data\s*>/gi, '[REDACTED_OPENING_DELIMITER]');
}

/**
 * Pre-scans untrusted email headers, body, OCR text, decoded QR strings, and attachment names
 * for prompt-injection evasion attempts and neutralizes XML delimiters so untrusted content
 * cannot escape <untrusted_email_evidence>...</untrusted_email_evidence>.
 */
export function sanitizeAndScanPromptInjection(
  headers: string,
  body: string,
  extra?: PromptInjectionExtraInputs
): PromptInjectionScanResult {
  const ocrText = typeof extra?.ocrText === 'string' ? extra.ocrText : '';
  const qrStrings = Array.isArray(extra?.decodedQrStrings)
    ? extra.decodedQrStrings.filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
    : [];
  const attachmentNames = Array.isArray(extra?.attachmentFilenames)
    ? extra.attachmentFilenames.filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
    : [];

  const sources: Array<{ source: PromptInjectionFinding['source']; text: string }> = [
    { source: 'headers', text: headers || '' },
    { source: 'body', text: body || '' },
    ...(ocrText ? [{ source: 'ocr_text' as const, text: ocrText }] : []),
    ...(qrStrings.length > 0 ? [{ source: 'qr_code' as const, text: qrStrings.join('\n') }] : []),
    ...(attachmentNames.length > 0
      ? [{ source: 'attachment_metadata' as const, text: attachmentNames.join('\n') }]
      : []),
  ];

  const decodeForScan = (raw: string): string => {
    let decoded = raw;
    try {
      decoded = decodeURIComponent(raw.replace(/\+/g, ' '));
    } catch {
      decoded = raw.replace(/\+/g, ' ').replace(/%20/gi, ' ');
    }
    return decoded;
  };

  const findings: PromptInjectionFinding[] = [];
  const reasonSet = new Set<string>();

  for (const entry of sources) {
    const normalized = decodeForScan(entry.text);
    for (const pattern of INJECTION_PATTERNS) {
      if (pattern.regex.test(entry.text) || pattern.regex.test(normalized)) {
        findings.push({ source: entry.source, label: pattern.label });
        const taggedReason =
          entry.source === 'headers' || entry.source === 'body'
            ? pattern.label
            : `[${entry.source.toUpperCase()}] ${pattern.label}`;
        reasonSet.add(taggedReason);
      }
    }
  }

  return {
    detected: findings.length > 0,
    reasons: Array.from(reasonSet),
    findings,
    sanitizedHeaders: neutralizeUntrustedDelimiters(headers || ''),
    sanitizedBody: neutralizeUntrustedDelimiters(body || ''),
    sanitizedOcrText: neutralizeUntrustedDelimiters(ocrText),
    sanitizedQrStrings: qrStrings.map((q) => neutralizeUntrustedDelimiters(q)),
  };
}

/**
 * Generates and structurally validates an OASIS STIX 2.1 JSON bundle from the triage report.
 */
export function buildStixBundle(
  report: TriageReport,
  meta?: {
    caseId?: string;
    orgId?: string;
    subject?: string;
    messageId?: string;
    fromEmail?: string;
    toEmails?: string[];
  }
): Record<string, unknown> {
  return buildValidatedStix21Bundle(report, meta) as unknown as Record<string, unknown>;
}

