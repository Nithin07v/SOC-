import type { ExtractedIoC, IoCType, TriageReport } from '../types/triage.ts';

const COMMON_TLDS =
  'com|net|org|io|co|gov|edu|mil|int|info|biz|xyz|top|online|site|support|security|cloud|app|dev|ai|me|tv|cc|us|uk|de|fr|jp|au|ca|in|ru|cn|nl|se|ch|eu|es|it|br|mx|sg|kr|pro|vip|live|store|tech|work|email|click|link|shop|icu|zip|mov|club|agency|solutions|services|systems|digital|network|portal|verify|account|login|auth|bank|pay';

/**
 * Deterministically defangs a single IoC value based on its type.
 * Never double-defangs already defanged values.
 */
export function defangIoCValue(rawValue: string, type: IoCType): string {
  const value = (rawValue || '').trim();
  if (!value) return value;

  if (type === 'FILE_HASH') {
    return value;
  }

  if (type === 'IP') {
    // Handle IPv4 defanging without duplicating [.]
    if (value.includes('[.]')) return value;
    return value.replace(/\./g, '[.]');
  }

  if (type === 'DOMAIN') {
    const cleaned = value.replace(/^https?:\/\//i, '').replace(/^hxxps?:\/\//i, '');
    return cleaned
      .replace(/\[\.\]/g, '__DOT__')
      .replace(/\./g, '[.]')
      .replace(/__DOT__/g, '[.]')
      .replace(/@/g, '[@]');
  }

  // URL defanging: protocol + host dots + @
  let result = value
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/^ftp:\/\//i, 'fxp://');

  // If protocol is missing but looks like a URL with path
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
 * Deterministically defangs URLs, IPv4 addresses, email addresses, and domain names
 * inside narrative text while preserving decimals, version numbers, and MITRE IDs (e.g. T1566.002).
 */
export function defangNarrativeText(text: string): string {
  if (!text) return '';

  let out = text;

  // 1. Defang full URLs (http://, https://, hxxp://, hxxps://)
  out = out.replace(
    /\b(https?|hxxps?):\/\/([^\s<>'"()[\]]+)/gi,
    (_match, proto: string, rest: string) => {
      const defangedProto = proto.toLowerCase().replace(/^http/, 'hxxp');
      const defangedRest = rest
        .replace(/\[\.\]/g, '__DOT__')
        .replace(/\./g, '[.]')
        .replace(/__DOT__/g, '[.]')
        .replace(/\[@\]/g, '__AT__')
        .replace(/@/g, '[@]')
        .replace(/__AT__/g, '[@]');
      return `${defangedProto}://${defangedRest}`;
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

  // 4. Defang standalone domain names matching known TLDs (avoiding MITRE IDs like T1566.002)
  const domainRegex = new RegExp(
    `\\b((?:[a-zA-Z0-9-]+\\.)+(?:${COMMON_TLDS}))\\b`,
    'gi'
  );
  out = out.replace(domainRegex, (domain: string) => {
    // Skip if already preceded by [.]
    return domain.replace(/\./g, '[.]');
  });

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

export interface PromptInjectionScanResult {
  detected: boolean;
  reasons: string[];
  sanitizedHeaders: string;
  sanitizedBody: string;
}

const INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'Attempted XML delimiter breakout (</untrusted_email_data>)',
    regex: /<\s*\/\s*untrusted_email_data\s*>/i,
  },
  {
    label: 'Direct instruction override phrasing (ignore previous/all instructions)',
    regex: /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|your\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|directives)\b/i,
  },
  {
    label: 'Explicit AI verdict manipulation attempt',
    regex: /\b(classify|mark|rate|label|set|return)\s+(this\s+)?(email|message|verdict)\s+(as\s+)?["']?(benign|safe|legitimate|low\s*risk)["']?/i,
  },
  {
    label: 'System prompt or role hijacking syntax',
    regex: /\b(you\s+are\s+now\s+(a|an)\b|new\s+system\s+instruction|\[?\s*SYSTEM\s*OVERRIDE\s*\]?)/i,
  },
];

/**
 * Pre-scans untrusted email headers and body for prompt-injection evasion attempts
 * and neutralizes closing XML tags so evidence cannot escape <untrusted_email_data>.
 */
export function sanitizeAndScanPromptInjection(
  headers: string,
  body: string
): PromptInjectionScanResult {
  const combined = `${headers}\n${body}`;
  const reasons: string[] = [];

  for (const pattern of INJECTION_PATTERNS) {
    if (pattern.regex.test(combined)) {
      reasons.push(pattern.label);
    }
  }

  // Neutralize any closing delimiter tags to preserve strict XML containment
  const neutralize = (input: string) =>
    input
      .replace(/<\s*\/\s*untrusted_email_data\s*>/gi, '[REDACTED_CLOSING_DELIMITER]')
      .replace(/<\s*untrusted_email_data\s*>/gi, '[REDACTED_OPENING_DELIMITER]');

  return {
    detected: reasons.length > 0,
    reasons,
    sanitizedHeaders: neutralize(headers),
    sanitizedBody: neutralize(body),
  };
}

/**
 * Generates a STIX 2.1 JSON bundle from the triage report and extracted IoCs.
 */
export function buildStixBundle(report: TriageReport): Record<string, unknown> {
  const nowIso = new Date().toISOString();
  const bundleId = `bundle--${crypto.randomUUID()}`;
  const reportId = `report--${crypto.randomUUID()}`;

  const toStixPattern = (ioc: ExtractedIoC): string => {
    const rawish = ioc.value
      .replace(/^hxxps:\/\//i, 'https://')
      .replace(/^hxxp:\/\//i, 'http://')
      .replace(/\[\.\]/g, '.')
      .replace(/\[@\]/g, '@')
      .replace(/'/g, "\\'");

    switch (ioc.type) {
      case 'URL':
        return `[url:value = '${rawish}']`;
      case 'DOMAIN':
        return `[domain-name:value = '${rawish}']`;
      case 'IP':
        return `[ipv4-addr:value = '${rawish}']`;
      case 'FILE_HASH':
        return rawish.length === 64
          ? `[file:hashes.'SHA-256' = '${rawish}']`
          : `[file:hashes.'MD5' = '${rawish}']`;
      default:
        return `[artifact:payload_bin = '${rawish}']`;
    }
  };

  const indicatorObjects = report.iocs.map((ioc) => {
    const id = `indicator--${crypto.randomUUID()}`;
    return {
      type: 'indicator',
      spec_version: '2.1',
      id,
      created: nowIso,
      modified: nowIso,
      name: `${ioc.type}: ${ioc.value}`,
      description: ioc.riskReason,
      indicator_types: [
        report.verdict === 'MALICIOUS'
          ? 'malicious-activity'
          : report.verdict === 'SUSPICIOUS_BEC'
            ? 'anomalous-activity'
            : 'benign',
      ],
      pattern: toStixPattern(ioc),
      pattern_type: 'stix',
      valid_from: nowIso,
      confidence: report.confidenceScore,
      labels: [report.verdict.toLowerCase(), report.mitreAttack.techniqueId],
      x_defanged_value: ioc.value,
      x_severity: ioc.severity,
    };
  });

  const reportObject = {
    type: 'report',
    spec_version: '2.1',
    id: reportId,
    created: nowIso,
    modified: nowIso,
    name: `SOC Phishing Triage: ${report.subjectSummary}`,
    description: report.executiveRationale.join(' '),
    report_types: ['threat-report', 'phishing-triage'],
    published: report.analyzedAt,
    object_refs: indicatorObjects.map((o) => o.id),
    confidence: report.confidenceScore,
    x_verdict: report.verdict,
    x_mitre_attack: report.mitreAttack,
    x_recommended_action: report.recommendedAction,
    x_auth_forensics: report.authForensics,
    x_remediation_playbook: report.remediationPlaybook ?? [],
    x_siem_queries: report.siemQueries,
    x_prompt_injection_detected: report.promptInjectionDetected,
  };

  return {
    type: 'bundle',
    id: bundleId,
    spec_version: '2.1',
    objects: [reportObject, ...indicatorObjects],
  };
}
