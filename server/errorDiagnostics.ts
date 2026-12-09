import { TokenVerificationError } from './firebaseAdmin.ts';

export type ServerDiagnosticCode =
  | 'DB_AUTH_FAILED'
  | 'DB_TLS_ERROR'
  | 'DB_SCHEMA_MISSING'
  | 'DB_CONNECTION_ERROR'
  | 'FIREBASE_CREDENTIAL_ERROR'
  | 'INTERNAL_SERVER_ERROR';

export interface ClassifiedServerError {
  code: ServerDiagnosticCode;
  httpStatus: number;
  clientMessage: string;
  pgCode?: string;
  errCode?: string;
  errName?: string;
}

interface InspectedErrorNode {
  name?: string;
  code?: string;
  message: string;
  isTokenConfigError: boolean;
}

const TLS_ERROR_CODES = new Set([
  'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'ERR_SSL_WRONG_VERSION_NUMBER',
  'ERR_TLS_HANDSHAKE_TIMEOUT',
]);

const DB_AUTH_PG_CODES = new Set(['28P01', '28000', '3D000']);
const DB_SCHEMA_PG_CODES = new Set(['42P01', '42703', '42501']);
const DB_CONN_PG_CODES = new Set(['08000', '08001', '08003', '08004', '08006', '57P01', '57P03', '53300']);
const DB_CONN_NET_CODES = new Set([
  'ECONNREFUSED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'ETIMEDOUT',
  'ECONNRESET',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EPIPE',
]);

const FIREBASE_CREDENTIAL_CODES = new Set([
  'app/invalid-credential',
  'auth/invalid-credential',
  'auth/insufficient-permission',
  'auth/project-not-found',
]);

function collectErrorChain(err: unknown, maxDepth = 8): InspectedErrorNode[] {
  const nodes: InspectedErrorNode[] = [];
  const seen = new Set<unknown>();
  let cursor: unknown = err;

  for (let depth = 0; depth < maxDepth && cursor && typeof cursor === 'object'; depth += 1) {
    if (seen.has(cursor)) break;
    seen.add(cursor);

    const record = cursor as {
      name?: unknown;
      code?: unknown;
      message?: unknown;
      cause?: unknown;
      originalError?: unknown;
      errors?: unknown;
    };

    const name = typeof record.name === 'string' ? record.name : undefined;
    const code =
      typeof record.code === 'string' || typeof record.code === 'number'
        ? String(record.code)
        : undefined;
    const message = typeof record.message === 'string' ? record.message : '';
    const isTokenConfigError =
      cursor instanceof TokenVerificationError && cursor.code === 'CONFIG_ERROR';

    nodes.push({ name, code, message, isTokenConfigError });

    if (Array.isArray(record.errors) && record.errors.length > 0 && !record.cause) {
      cursor = record.errors[0];
    } else {
      cursor = record.cause ?? record.originalError;
    }
  }

  return nodes;
}

/**
 * Classifies database, TLS, schema, connectivity, and Firebase credential failures into safe,
 * actionable diagnostic codes without ever exposing secrets, connection strings, or raw SQL.
 */
export function classifyServerError(err: unknown): ClassifiedServerError {
  const chain = collectErrorChain(err);
  const firstNamed = chain.find((n) => n.name)?.name;
  const pgCode = chain.find((n) => n.code && /^[0-9A-Z]{5}$/.test(n.code))?.code;
  const errCode = chain.find((n) => n.code && !/^[0-9A-Z]{5}$/.test(n.code))?.code;

  for (const node of chain) {
    const code = node.code ?? '';
    const msg = node.message;

    if (
      node.isTokenConfigError ||
      FIREBASE_CREDENTIAL_CODES.has(code) ||
      /FIREBASE_SERVICE_ACCOUNT_JSON|Could not load the default credentials|invalid_grant|DECODER routines::unsupported/i.test(
        msg
      )
    ) {
      return {
        code: 'FIREBASE_CREDENTIAL_ERROR',
        httpStatus: 500,
        clientMessage:
          'Firebase Admin SDK credentials are invalid or misconfigured. Verify FIREBASE_SERVICE_ACCOUNT_JSON and FIREBASE_PROJECT_ID.',
        pgCode,
        errCode: code || errCode,
        errName: node.name ?? firstNamed,
      };
    }

    if (
      TLS_ERROR_CODES.has(code) ||
      code.startsWith('ERR_TLS_') ||
      code.startsWith('ERR_SSL_') ||
      /self[- ]signed certificate|unable to verify the first certificate|unable to get local issuer certificate|certificate has expired|does not support ssl|tls handshake|ssl\/tls/i.test(
        msg
      )
    ) {
      return {
        code: 'DB_TLS_ERROR',
        httpStatus: 500,
        clientMessage:
          'Database TLS/SSL handshake failed (certificate verification rejected). Verify DATABASE_URL sslmode and DATABASE_SSL_REJECT_UNAUTHORIZED settings.',
        pgCode,
        errCode: code || errCode,
        errName: node.name ?? firstNamed,
      };
    }

    if (
      DB_AUTH_PG_CODES.has(code) ||
      /password authentication failed|tenant or user not found|sasl|no pg_hba\.conf entry|role .* does not exist|database .* does not exist/i.test(
        msg
      )
    ) {
      return {
        code: 'DB_AUTH_FAILED',
        httpStatus: 500,
        clientMessage:
          'Database authentication failed. Verify DATABASE_URL credentials and Supabase pooler username/password.',
        pgCode: DB_AUTH_PG_CODES.has(code) ? code : pgCode,
        errCode,
        errName: node.name ?? firstNamed,
      };
    }

    if (
      DB_SCHEMA_PG_CODES.has(code) ||
      /relation ".*" does not exist|column ".*" does not exist|permission denied for (?:schema|table|relation)/i.test(
        msg
      )
    ) {
      return {
        code: 'DB_SCHEMA_MISSING',
        httpStatus: 500,
        clientMessage:
          'Database schema is missing required tables or columns. Run npm run db:init or verify PostgreSQL DDL privileges.',
        pgCode: DB_SCHEMA_PG_CODES.has(code) ? code : pgCode,
        errCode,
        errName: node.name ?? firstNamed,
      };
    }

    if (
      DB_CONN_PG_CODES.has(code) ||
      DB_CONN_NET_CODES.has(code) ||
      /timeout exceeded when trying to connect|connection terminated unexpectedly|connect ECONNREFUSED|getaddrinfo ENOTFOUND|remaining connection slots|max clients reached|too many clients/i.test(
        msg
      )
    ) {
      return {
        code: 'DB_CONNECTION_ERROR',
        httpStatus: 500,
        clientMessage:
          'Unable to connect to PostgreSQL database. Verify DATABASE_URL host, port, and pooler availability.',
        pgCode: DB_CONN_PG_CODES.has(code) ? code : pgCode,
        errCode: DB_CONN_NET_CODES.has(code) ? code : errCode,
        errName: node.name ?? firstNamed,
      };
    }
  }

  return {
    code: 'INTERNAL_SERVER_ERROR',
    httpStatus: 500,
    clientMessage: 'Internal server error. Please try again later.',
    pgCode,
    errCode,
    errName: firstNamed,
  };
}

/**
 * Emits a structured single-line JSON diagnostic log to stderr for Vercel / Cloud Run log search
 * while strictly avoiding logging DATABASE_URL, passwords, private keys, or bearer tokens.
 */
export function logStructuredServerError(context: string, err: unknown): ClassifiedServerError {
  const classified = classifyServerError(err);
  const payload: Record<string, unknown> = {
    level: 'error',
    component: 'soc-api',
    context,
    code: classified.code,
    ...(classified.pgCode ? { pgCode: classified.pgCode } : {}),
    ...(classified.errCode ? { errCode: classified.errCode } : {}),
    ...(classified.errName ? { errName: classified.errName } : {}),
    timestamp: new Date().toISOString(),
  };
  console.error(JSON.stringify(payload));
  return classified;
}
