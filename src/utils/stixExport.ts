import type { ExtractedIoC, TriageReport } from '../types/triage.ts';
import { undefangForSiem } from './siemQueries.ts';

const UUID_V4_SUFFIX = '[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const STIX_ID_REGEX = new RegExp(`^[a-z0-9-]+--${UUID_V4_SUFFIX}$`, 'i');

export interface Stix21Object {
  type: string;
  spec_version: '2.1';
  id: string;
  [key: string]: unknown;
}

export interface Stix21Bundle {
  type: 'bundle';
  id: string;
  objects: Stix21Object[];
}

export interface Stix21ValidationResult {
  valid: boolean;
  errors: string[];
}

function makeStixId(type: string): string {
  return `${type}--${crypto.randomUUID()}`;
}

function escapeStixPatternValue(raw: string): string {
  return raw
    .replace(/[\r\n\x00-\x1F\x7F]/g, '')
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'");
}

function extractBareEmail(raw: string | undefined): string | null {
  if (!raw) return null;
  const undefanged = undefangForSiem(raw);
  const angle = undefanged.match(/<([^<>@\s]+@[^<>@\s]+)>/);
  const candidate = (angle ? angle[1] : undefanged).trim().toLowerCase();
  return /^[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(candidate) ? candidate : null;
}

/**
 * Generates an OASIS STIX 2.1 compliant JSON bundle containing:
 * - Cyber-observable Objects (email-message, email-addr, domain-name, ipv4-addr, ipv6-addr, url, file)
 * - observed-data SDO referencing all extracted observables
 * - indicator SDOs with valid STIX 2.1 patterning
 * - relationship SROs (`based-on`) linking every indicator -> observed-data
 * - report SDO tying the triage assessment together
 */
export function buildStix21Bundle(
  report: TriageReport,
  meta?: { caseId?: string; orgId?: string }
): Stix21Bundle {
  const nowIso = new Date().toISOString();
  const observedIso = report.analyzedAt || nowIso;
  const bundleId = makeStixId('bundle');
  const observedDataId = makeStixId('observed-data');
  const reportId = makeStixId('report');

  const scoObjects: Stix21Object[] = [];
  const scoIdByKey = new Map<string, string>();
  const indicatorObjects: Stix21Object[] = [];
  const relationshipObjects: Stix21Object[] = [];

  const registerSco = (key: string, sco: Stix21Object): string => {
    const existing = scoIdByKey.get(key);
    if (existing) return existing;
    scoIdByKey.set(key, sco.id);
    scoObjects.push(sco);
    return sco.id;
  };

  // 1. Cyber-observable: Sender email-addr + email-message SCO
  const senderEmail = extractBareEmail(report.authForensics.fromAddress);
  let fromRef: string | undefined;
  if (senderEmail) {
    fromRef = registerSco(`email-addr:${senderEmail}`, {
      type: 'email-addr',
      spec_version: '2.1',
      id: makeStixId('email-addr'),
      value: senderEmail,
    });
  }

  const additionalHeaders: Record<string, string> = {};
  if (report.authForensics.replyToAddress && report.authForensics.replyToAddress !== 'Not specified') {
    additionalHeaders['Reply-To'] = undefangForSiem(report.authForensics.replyToAddress);
  }
  if (report.authForensics.returnPath && report.authForensics.returnPath !== 'Not specified') {
    additionalHeaders['Return-Path'] = undefangForSiem(report.authForensics.returnPath);
  }
  if (report.authForensics.messageId && report.authForensics.messageId !== 'Not specified') {
    additionalHeaders['Message-ID'] = report.authForensics.messageId;
  }

  const emailMessageSco: Stix21Object = {
    type: 'email-message',
    spec_version: '2.1',
    id: makeStixId('email-message'),
    is_multipart: Boolean((report.authForensics.attachments?.length ?? 0) > 0),
    subject: report.subjectSummary,
    ...(fromRef ? { from_ref: fromRef } : {}),
    ...(report.authForensics.dateHeader && report.authForensics.dateHeader !== 'Not specified'
      ? { date: observedIso }
      : {}),
    ...(report.authForensics.messageId && report.authForensics.messageId !== 'Not specified'
      ? { message_id: report.authForensics.messageId }
      : {}),
    ...(Object.keys(additionalHeaders).length > 0
      ? { additional_header_fields: additionalHeaders }
      : {}),
  };
  registerSco('email-message:primary', emailMessageSco);

  // 2. Passive Attachment File SCOs (with SHA-256)
  for (const att of report.authForensics.attachments ?? []) {
    if (/^[a-f0-9]{64}$/i.test(att.sha256)) {
      const hashLower = att.sha256.toLowerCase();
      registerSco(`file:${hashLower}`, {
        type: 'file',
        spec_version: '2.1',
        id: makeStixId('file'),
        name: att.filename,
        size: att.sizeBytes,
        mime_type: att.contentType,
        hashes: {
          'SHA-256': hashLower,
        },
      });
    }
  }

  // 3. Indicator SDOs + corresponding SCOs + `based-on` Relationship SROs
  const indicatorTypes = [
    report.verdict === 'MALICIOUS'
      ? 'malicious-activity'
      : report.verdict === 'SUSPICIOUS_BEC'
        ? 'anomalous-activity'
        : report.verdict === 'SPAM'
          ? 'unwanted-activity'
          : 'benign',
  ];

  const seenPatterns = new Set<string>();

  const addIndicatorFromIoC = (ioc: ExtractedIoC): void => {
    const rawVal = undefangForSiem(ioc.value);
    if (!rawVal) return;

    const escaped = escapeStixPatternValue(rawVal);
    let pattern: string;

    switch (ioc.type) {
      case 'URL': {
        pattern = `[url:value = '${escaped}']`;
        registerSco(`url:${rawVal.toLowerCase()}`, {
          type: 'url',
          spec_version: '2.1',
          id: makeStixId('url'),
          value: rawVal,
        });
        break;
      }
      case 'DOMAIN': {
        const cleanDom = rawVal.toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
        if (!cleanDom) return;
        pattern = `[domain-name:value = '${escapeStixPatternValue(cleanDom)}']`;
        registerSco(`domain:${cleanDom}`, {
          type: 'domain-name',
          spec_version: '2.1',
          id: makeStixId('domain-name'),
          value: cleanDom,
        });
        break;
      }
      case 'IP': {
        const isIpv6 = rawVal.includes(':');
        const scoType = isIpv6 ? 'ipv6-addr' : 'ipv4-addr';
        pattern = `[${scoType}:value = '${escaped}']`;
        registerSco(`${scoType}:${rawVal.toLowerCase()}`, {
          type: scoType,
          spec_version: '2.1',
          id: makeStixId(scoType),
          value: rawVal,
        });
        break;
      }
      case 'FILE_HASH': {
        const hashLower = rawVal.toLowerCase();
        const algo = hashLower.length === 64 ? 'SHA-256' : hashLower.length === 40 ? 'SHA-1' : 'MD5';
        pattern = `[file:hashes.'${algo}' = '${escapeStixPatternValue(hashLower)}']`;
        registerSco(`file:${hashLower}`, {
          type: 'file',
          spec_version: '2.1',
          id: makeStixId('file'),
          hashes: {
            [algo]: hashLower,
          },
        });
        break;
      }
      default:
        return;
    }

    if (seenPatterns.has(pattern)) return;
    seenPatterns.add(pattern);

    const indicatorId = makeStixId('indicator');
    indicatorObjects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: indicatorId,
      created: nowIso,
      modified: nowIso,
      name: `${ioc.type}: ${ioc.value}`,
      description: ioc.riskReason,
      indicator_types: indicatorTypes,
      pattern,
      pattern_type: 'stix',
      valid_from: observedIso,
      confidence: report.confidenceScore,
      labels: [report.verdict.toLowerCase(), report.mitreAttack.techniqueId],
      x_defanged_value: ioc.value,
      x_severity: ioc.severity,
    });

    relationshipObjects.push({
      type: 'relationship',
      spec_version: '2.1',
      id: makeStixId('relationship'),
      created: nowIso,
      modified: nowIso,
      relationship_type: 'based-on',
      source_ref: indicatorId,
      target_ref: observedDataId,
    });
  };

  for (const ioc of report.iocs) {
    addIndicatorFromIoC(ioc);
  }

  // Ensure attachments with SHA-256 hashes also produce file indicators if not already in report.iocs
  for (const att of report.authForensics.attachments ?? []) {
    if (/^[a-f0-9]{64}$/i.test(att.sha256)) {
      addIndicatorFromIoC({
        type: 'FILE_HASH',
        value: att.sha256.toLowerCase(),
        riskReason: `Passive attachment SHA-256 (${att.filename}, ${att.contentType})`,
        severity: report.verdict === 'MALICIOUS' ? 'HIGH' : 'INFO',
      });
    }
  }

  // 4. observed-data SDO referencing all Cyber-observable Objects
  const observedDataObject: Stix21Object = {
    type: 'observed-data',
    spec_version: '2.1',
    id: observedDataId,
    created: nowIso,
    modified: nowIso,
    first_observed: observedIso,
    last_observed: observedIso,
    number_observed: 1,
    object_refs: scoObjects.map((o) => o.id),
  };

  // 5. Report SDO summarizing the SOC case
  const reportObjectRefs = [
    observedDataId,
    ...indicatorObjects.map((o) => o.id),
    ...relationshipObjects.map((o) => o.id),
  ];

  const reportObject: Stix21Object = {
    type: 'report',
    spec_version: '2.1',
    id: reportId,
    created: nowIso,
    modified: nowIso,
    name: `SOC Phishing Triage: ${report.subjectSummary}`,
    description: report.executiveRationale.join(' '),
    report_types: ['threat-report', 'phishing-triage'],
    published: observedIso,
    object_refs: reportObjectRefs,
    confidence: report.confidenceScore,
    x_case_id: meta?.caseId ?? report.id,
    ...(meta?.orgId ? { x_org_id: meta.orgId } : {}),
    x_verdict: report.verdict,
    x_severity: report.severity ?? 'INFO',
    x_priority: report.priority ?? 'P4',
    x_mitre_attack: report.mitreAttack,
    x_recommended_action: report.recommendedAction,
    x_prompt_injection_detected: report.promptInjectionDetected,
  };

  return {
    type: 'bundle',
    id: bundleId,
    objects: [
      reportObject,
      observedDataObject,
      ...scoObjects,
      ...indicatorObjects,
      ...relationshipObjects,
    ],
  };
}

/**
 * Structurally validates an OASIS STIX 2.1 bundle prior to download/export.
 */
export function validateStix21Bundle(bundle: unknown): Stix21ValidationResult {
  const errors: string[] = [];
  if (!bundle || typeof bundle !== 'object') {
    return { valid: false, errors: ['Bundle must be a JSON object.'] };
  }

  const b = bundle as Partial<Stix21Bundle>;
  if (b.type !== 'bundle') {
    errors.push('Top-level type must be "bundle".');
  }
  if (typeof b.id !== 'string' || !/^bundle--[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(b.id)) {
    errors.push('Bundle id must match "bundle--<uuidv4>".');
  }
  if (!Array.isArray(b.objects) || b.objects.length === 0) {
    errors.push('Bundle must contain a non-empty objects array.');
    return { valid: false, errors };
  }

  const idToType = new Map<string, string>();
  for (const obj of b.objects) {
    if (!obj || typeof obj !== 'object') {
      errors.push('Encountered non-object entry in bundle.objects.');
      continue;
    }
    if (obj.spec_version !== '2.1') {
      errors.push(`Object ${String(obj.id)} missing spec_version "2.1".`);
    }
    if (typeof obj.id !== 'string' || !STIX_ID_REGEX.test(obj.id)) {
      errors.push(`Object id "${String(obj.id)}" is not a valid STIX 2.1 UUIDv4 identifier.`);
    } else if (typeof obj.type === 'string' && !obj.id.startsWith(`${obj.type}--`)) {
      errors.push(`Object id "${obj.id}" prefix does not match type "${obj.type}".`);
    } else {
      idToType.set(obj.id, String(obj.type));
    }
  }

  const observedDataIds = new Set<string>();
  const indicatorIds = new Set<string>();

  for (const obj of b.objects) {
    if (obj.type === 'observed-data') {
      observedDataIds.add(obj.id);
      if (!Array.isArray(obj.object_refs) || obj.object_refs.length === 0) {
        errors.push(`observed-data ${obj.id} must reference at least one cyber-observable.`);
      } else {
        for (const ref of obj.object_refs) {
          if (typeof ref !== 'string' || !idToType.has(ref)) {
            errors.push(`observed-data ${obj.id} contains dangling object_ref "${String(ref)}".`);
          }
        }
      }
    }

    if (obj.type === 'indicator') {
      indicatorIds.add(obj.id);
      if (obj.pattern_type !== 'stix') {
        errors.push(`indicator ${obj.id} must set pattern_type to "stix".`);
      }
      if (
        typeof obj.pattern !== 'string' ||
        !/^\[[a-z0-9-]+:[a-z0-9_.'-]+\s*=\s*'[^']+'\]$/i.test(obj.pattern.replace(/\\'/g, ''))
      ) {
        errors.push(`indicator ${obj.id} contains invalid STIX pattern syntax.`);
      }
      if (typeof obj.valid_from !== 'string' || !obj.valid_from) {
        errors.push(`indicator ${obj.id} missing valid_from timestamp.`);
      }
    }

    if (obj.type === 'relationship') {
      if (obj.relationship_type !== 'based-on') {
        errors.push(`relationship ${obj.id} expected relationship_type "based-on".`);
      }
      const src = String(obj.source_ref ?? '');
      const tgt = String(obj.target_ref ?? '');
      if (!idToType.has(src) || idToType.get(src) !== 'indicator') {
        errors.push(`relationship ${obj.id} source_ref "${src}" must reference an indicator SDO.`);
      }
      if (!idToType.has(tgt) || idToType.get(tgt) !== 'observed-data') {
        errors.push(`relationship ${obj.id} target_ref "${tgt}" must reference an observed-data SDO.`);
      }
    }
  }

  if (observedDataIds.size === 0) {
    errors.push('Bundle must contain at least one observed-data SDO.');
  }

  for (const indId of indicatorIds) {
    const hasBasedOn = b.objects.some(
      (o) =>
        o.type === 'relationship' &&
        o.relationship_type === 'based-on' &&
        o.source_ref === indId &&
        observedDataIds.has(String(o.target_ref ?? ''))
    );
    if (!hasBasedOn) {
      errors.push(`indicator ${indId} is missing a "based-on" relationship to observed-data.`);
    }
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Builds and structurally validates an OASIS STIX 2.1 bundle, throwing on validation failure.
 */
export function buildValidatedStix21Bundle(
  report: TriageReport,
  meta?: { caseId?: string; orgId?: string }
): Stix21Bundle {
  const bundle = buildStix21Bundle(report, meta);
  const validation = validateStix21Bundle(bundle);
  if (!validation.valid) {
    throw new Error(`STIX 2.1 bundle validation failed: ${validation.errors.join('; ')}`);
  }
  return bundle;
}
