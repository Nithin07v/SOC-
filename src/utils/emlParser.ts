import type { AttachmentMetadata } from '../types/triage.ts';

export interface ParsedEmlResult {
  headers: string;
  body: string;
  plainTextPart: string;
  htmlPart: string;
  subject: string;
  from: string;
  to: string;
  cc: string;
  date: string;
  messageId: string;
  attachments: AttachmentMetadata[];
}

// Pure synchronous FIPS 180-4 SHA-256 implementation (works identically in browser & Node.js without executing payloads)
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Bytes(data: Uint8Array): string {
  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  padded[data.length] = 0x80;

  const view = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((n) => n.toString(16).padStart(8, '0'))
    .join('');
}

export function sha256String(input: string): string {
  return sha256Bytes(new TextEncoder().encode(input));
}

function decodeQuotedPrintable(input: string): string {
  const unfolded = input.replace(/=\r?\n/g, '');
  return unfolded.replace(/=([0-9A-Fa-f]{2})/g, (_match, hex: string) => {
    try {
      return String.fromCharCode(parseInt(hex, 16));
    } catch {
      return _match;
    }
  });
}

function decodeBase64ToBytes(input: string): Uint8Array | null {
  try {
    const cleaned = input.replace(/\s+/g, '');
    if (!cleaned || !/^[A-Za-z0-9+/=_-]+$/.test(cleaned)) {
      return null;
    }
    const standard = cleaned.replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(standard);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function decodeBase64Safe(input: string): string {
  const bytes = decodeBase64ToBytes(input);
  if (!bytes) return input;
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

function decodePartBody(body: string, encoding: string): string {
  const enc = encoding.trim().toLowerCase();
  if (enc === 'quoted-printable') {
    return decodeQuotedPrintable(body);
  }
  if (enc === 'base64') {
    return decodeBase64Safe(body);
  }
  return body;
}

function decodePartRawBytes(body: string, encoding: string): Uint8Array {
  const enc = encoding.trim().toLowerCase();
  if (enc === 'base64') {
    const decoded = decodeBase64ToBytes(body);
    if (decoded) return decoded;
  }
  if (enc === 'quoted-printable') {
    return new TextEncoder().encode(decodeQuotedPrintable(body));
  }
  return new TextEncoder().encode(body);
}

function parseHeaderMap(rawHeaders: string): Record<string, string> {
  const unfolded = rawHeaders.replace(/\r?\n[ \t]+/g, ' ');
  const map: Record<string, string> = {};
  for (const line of unfolded.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const key = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      if (!map[key]) {
        map[key] = val;
      }
    }
  }
  return map;
}

function extractBoundary(contentType: string): string | null {
  const match = contentType.match(/boundary=(?:"([^"]+)"|([^\s;]+))/i);
  return match ? (match[1] || match[2] || null) : null;
}

function extractAttachmentFilename(disposition: string, contentType: string): string {
  const dispMatch = disposition.match(/filename\*?=(?:"([^"]+)"|([^\s;]+))/i);
  if (dispMatch) {
    return (dispMatch[1] || dispMatch[2] || '').replace(/^utf-8''/i, '').trim();
  }
  const ctMatch = contentType.match(/name\*?=(?:"([^"]+)"|([^\s;]+))/i);
  if (ctMatch) {
    return (ctMatch[1] || ctMatch[2] || '').replace(/^utf-8''/i, '').trim();
  }
  return '';
}

function extractMimeParts(
  rawBody: string,
  contentType: string,
  transferEncoding: string
): { plain: string[]; html: string[]; attachments: AttachmentMetadata[] } {
  const plain: string[] = [];
  const html: string[] = [];
  const attachments: AttachmentMetadata[] = [];

  const boundary = extractBoundary(contentType);
  if (!boundary) {
    const decoded = decodePartBody(rawBody, transferEncoding);
    if (/text\/html/i.test(contentType)) {
      html.push(decoded);
    } else {
      plain.push(decoded);
    }
    return { plain, html, attachments };
  }

  const delimiter = `--${boundary}`;
  const segments = rawBody.split(delimiter);

  for (let i = 1; i < segments.length; i += 1) {
    const segment = segments[i];
    if (!segment || segment.startsWith('--')) continue;

    const trimmed = segment.replace(/^\r?\n/, '');
    const splitMatch = trimmed.match(/\r?\n\r?\n/);
    if (!splitMatch || splitMatch.index === undefined) continue;

    const partHeadersRaw = trimmed.slice(0, splitMatch.index);
    const partBodyRaw = trimmed
      .slice(splitMatch.index + splitMatch[0].length)
      .replace(/\r?\n$/, '');
    const partHeaders = parseHeaderMap(partHeadersRaw);
    const partCt = partHeaders['content-type'] || 'text/plain';
    const partEnc = partHeaders['content-transfer-encoding'] || '';
    const disposition = partHeaders['content-disposition'] || '';
    const attachmentName = extractAttachmentFilename(disposition, partCt);
    const isAttachment =
      /^attachment/i.test(disposition) ||
      (Boolean(attachmentName) && !/^text\/(?:plain|html)/i.test(partCt));

    if (isAttachment) {
      const payloadBytes = decodePartRawBytes(partBodyRaw, partEnc);
      attachments.push({
        filename: (attachmentName || 'unnamed-attachment.bin').slice(0, 160),
        contentType: partCt.split(';')[0].trim().toLowerCase(),
        disposition: disposition.split(';')[0].trim().toLowerCase() || 'attachment',
        sizeBytes: payloadBytes.byteLength,
        sha256: sha256Bytes(payloadBytes),
      });
      continue;
    }

    if (/multipart\//i.test(partCt)) {
      const nested = extractMimeParts(partBodyRaw, partCt, partEnc);
      plain.push(...nested.plain);
      html.push(...nested.html);
      attachments.push(...nested.attachments);
    } else if (/text\/html/i.test(partCt)) {
      html.push(decodePartBody(partBodyRaw, partEnc));
    } else if (/text\/plain/i.test(partCt)) {
      plain.push(decodePartBody(partBodyRaw, partEnc));
    }
  }

  return { plain, html, attachments };
}

/**
 * Deterministic RFC 5322 + MIME .eml parser (zero execution, zero network calls).
 * Extracts SMTP headers, decoded plain-text + HTML body sections, and attachment metadata
 * including deterministic SHA-256 hashes.
 */
export function parseEmlFileContent(rawContent: string): ParsedEmlResult {
  const normalized = rawContent.replace(/\r\n/g, '\n');
  const separatorIndex = normalized.indexOf('\n\n');

  if (separatorIndex === -1) {
    const headerMap = parseHeaderMap(normalized);
    return {
      headers: normalized.trim(),
      body: '',
      plainTextPart: '',
      htmlPart: '',
      subject: headerMap['subject'] || '',
      from: headerMap['from'] || '',
      to: headerMap['to'] || '',
      cc: headerMap['cc'] || '',
      date: headerMap['date'] || '',
      messageId: headerMap['message-id'] || '',
      attachments: [],
    };
  }

  const rawHeaders = normalized.slice(0, separatorIndex).trim();
  const rawBody = normalized.slice(separatorIndex + 2).trim();
  const headerMap = parseHeaderMap(rawHeaders);

  const contentType = headerMap['content-type'] || 'text/plain';
  const transferEncoding = headerMap['content-transfer-encoding'] || '';

  const parts = extractMimeParts(rawBody, contentType, transferEncoding);
  const plainTextPart = parts.plain.join('\n\n').trim();
  const htmlPart = parts.html.join('\n\n').trim();

  const attachmentSummaryBlock =
    parts.attachments.length > 0
      ? `\n\n--- EXTRACTED ATTACHMENT METADATA (PASSIVE SHA-256, NEVER EXECUTED) ---\n${parts.attachments
          .map(
            (a) =>
              `Attachment: ${a.filename} | Type: ${a.contentType} | Size: ${a.sizeBytes} bytes | SHA-256: ${a.sha256}`
          )
          .join('\n')}`
      : '';

  let combinedBody = '';
  if (plainTextPart && htmlPart) {
    combinedBody = `--- PLAIN TEXT PART ---\n${plainTextPart}\n\n--- HTML SOURCE PART ---\n${htmlPart}${attachmentSummaryBlock}`;
  } else if (htmlPart) {
    combinedBody = `${htmlPart}${attachmentSummaryBlock}`;
  } else if (plainTextPart) {
    combinedBody = `${plainTextPart}${attachmentSummaryBlock}`;
  } else {
    combinedBody = `${rawBody}${attachmentSummaryBlock}`;
  }

  return {
    headers: rawHeaders,
    body: combinedBody,
    plainTextPart,
    htmlPart,
    subject: headerMap['subject'] || '',
    from: headerMap['from'] || '',
    to: headerMap['to'] || '',
    cc: headerMap['cc'] || '',
    date: headerMap['date'] || '',
    messageId: headerMap['message-id'] || '',
    attachments: parts.attachments,
  };
}
