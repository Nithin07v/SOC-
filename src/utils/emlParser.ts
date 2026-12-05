export interface ParsedEmlResult {
  headers: string;
  body: string;
  plainTextPart: string;
  htmlPart: string;
  subject: string;
  from: string;
}

function decodeQuotedPrintable(input: string): string {
  // Join soft line breaks first
  const unfolded = input.replace(/=\r?\n/g, '');
  return unfolded.replace(/=([0-9A-Fa-f]{2})/g, (_match, hex: string) => {
    try {
      return String.fromCharCode(parseInt(hex, 16));
    } catch {
      return _match;
    }
  });
}

function decodeBase64Safe(input: string): string {
  try {
    const cleaned = input.replace(/\s+/g, '');
    const binary = atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return input;
  }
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

function extractMimeParts(
  rawBody: string,
  contentType: string,
  transferEncoding: string
): { plain: string[]; html: string[] } {
  const plain: string[] = [];
  const html: string[] = [];

  const boundary = extractBoundary(contentType);
  if (!boundary) {
    const decoded = decodePartBody(rawBody, transferEncoding);
    if (/text\/html/i.test(contentType)) {
      html.push(decoded);
    } else {
      plain.push(decoded);
    }
    return { plain, html };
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

    if (/^attachment/i.test(disposition)) {
      continue;
    }

    if (/multipart\//i.test(partCt)) {
      const nested = extractMimeParts(partBodyRaw, partCt, partEnc);
      plain.push(...nested.plain);
      html.push(...nested.html);
    } else if (/text\/html/i.test(partCt)) {
      html.push(decodePartBody(partBodyRaw, partEnc));
    } else if (/text\/plain/i.test(partCt)) {
      plain.push(decodePartBody(partBodyRaw, partEnc));
    }
  }

  return { plain, html };
}

/**
 * Client-side RFC 5322 + MIME .eml parser.
 * Splits raw .eml text into SMTP headers and decoded plain-text + HTML body sections.
 */
export function parseEmlFileContent(rawContent: string): ParsedEmlResult {
  const normalized = rawContent.replace(/\r\n/g, '\n');
  const separatorIndex = normalized.indexOf('\n\n');

  if (separatorIndex === -1) {
    return {
      headers: normalized.trim(),
      body: '',
      plainTextPart: '',
      htmlPart: '',
      subject: '',
      from: '',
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

  let combinedBody = '';
  if (plainTextPart && htmlPart) {
    combinedBody = `--- PLAIN TEXT PART ---\n${plainTextPart}\n\n--- HTML SOURCE PART ---\n${htmlPart}`;
  } else if (htmlPart) {
    combinedBody = htmlPart;
  } else if (plainTextPart) {
    combinedBody = plainTextPart;
  } else {
    combinedBody = rawBody;
  }

  return {
    headers: rawHeaders,
    body: combinedBody,
    plainTextPart,
    htmlPart,
    subject: headerMap['subject'] || '',
    from: headerMap['from'] || '',
  };
}
