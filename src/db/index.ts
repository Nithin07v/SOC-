import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool, type PoolConfig } from 'pg';
import * as schema from './schema.ts';

declare global {
  var _postgresPool: Pool | undefined;
  var _drizzleDb: NodePgDatabase<typeof schema> | undefined;
}

export interface PostgresEnvInput {
  DATABASE_URL?: string;
  DATABASE_PREFER_URL?: string;
  DATABASE_SSL?: string;
  DATABASE_SSL_REJECT_UNAUTHORIZED?: string;
  DATABASE_SSL_CA?: string;
  SQL_HOST?: string;
  SQL_PORT?: string;
  SQL_USER?: string;
  SQL_PASSWORD?: string;
  SQL_DB_NAME?: string;
  VERCEL?: string;
}

function isCloudSqlSocketHost(host: string | undefined): boolean {
  if (!host) return false;
  const normalized = host.trim().toLowerCase();
  return normalized.startsWith('/cloudsql/') || normalized.startsWith('/app/cloudsql/');
}

function isLocalHostname(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return (
    normalized === 'localhost' ||
    normalized === '127.0.0.1' ||
    normalized === '::1' ||
    isCloudSqlSocketHost(normalized)
  );
}

export function isSupabasePoolerHostname(host: string | undefined): boolean {
  if (!host) return false;
  const normalized = host.trim().toLowerCase();
  return (
    normalized === 'pooler.supabase.com' ||
    normalized.endsWith('.pooler.supabase.com')
  );
}

const CONFLICTING_SSL_QUERY_PARAMS = [
  'sslmode',
  'uselibpqcompat',
  'ssl',
  'sslcert',
  'sslkey',
  'sslrootcert',
] as const;

function stripSslQueryParamsFallback(rawUrl: string): string {
  const qIndex = rawUrl.lastIndexOf('?');
  if (qIndex === -1) return rawUrl;
  const hashIndex = rawUrl.indexOf('#', qIndex);
  const base = rawUrl.slice(0, qIndex);
  const query = hashIndex === -1 ? rawUrl.slice(qIndex + 1) : rawUrl.slice(qIndex + 1, hashIndex);
  const hash = hashIndex === -1 ? '' : rawUrl.slice(hashIndex);

  const stripSet = new Set<string>(CONFLICTING_SSL_QUERY_PARAMS);
  const kept = query.split('&').filter((segment) => {
    if (!segment) return false;
    const eqIndex = segment.indexOf('=');
    const rawKey = eqIndex === -1 ? segment : segment.slice(0, eqIndex);
    return !stripSet.has(rawKey.trim().toLowerCase());
  });

  return kept.length > 0 ? `${base}?${kept.join('&')}${hash}` : `${base}${hash}`;
}

/**
 * Builds PostgreSQL connection pool configuration supporting both Google AI Studio Cloud SQL
 * (SQL_* variables via Cloud SQL Auth Proxy Unix socket) and standard DATABASE_URL
 * (Vercel / Neon / Supabase / Render / localhost).
 *
 * Precedence:
 * - When running inside a Cloud SQL Auth Proxy runtime (SQL_HOST starts with `/app/cloudsql/`
 *   or `/cloudsql/` with SQL_USER + SQL_DB_NAME) outside Vercel, uses the provisioned Cloud SQL
 *   socket unless `DATABASE_PREFER_URL=true` is explicitly set.
 * - Otherwise (Vercel, localhost, external hosting), uses `DATABASE_URL` if set, falling back
 *   to `SQL_*` TCP parameters.
 *
 * TLS handling for DATABASE_URL follows standard PostgreSQL libpq semantics with explicit
 * Supabase Session/Transaction Pooler compatibility:
 * - When `DATABASE_SSL_REJECT_UNAUTHORIZED=false` or a Supabase pooler host (`*.pooler.supabase.com`)
 *   is detected without an explicit `DATABASE_SSL_CA` / `DATABASE_SSL_REJECT_UNAUTHORIZED=true`,
 *   conflicting SSL query parameters (`sslmode`, `ssl`, `uselibpqcompat`, `sslrootcert`, etc.)
 *   are stripped from `connectionString` and `ssl: { rejectUnauthorized: false }` is passed
 *   explicitly so `pg` (`pg-connection-string`) never triggers `SELF_SIGNED_CERT_IN_CHAIN`.
 * - On non-pooler hosts, `sslmode=verify-full` / `verify-ca`, `DATABASE_SSL_REJECT_UNAUTHORIZED=true`,
 *   or `DATABASE_SSL_CA` enforce strict CA verification (`rejectUnauthorized: true`).
 * - Always strips `sslmode`, `ssl`, and `uselibpqcompat` from `connectionString` so `pg@8.x`
 *   does not overwrite the explicit `ssl` object with `ssl: {}` or `ssl: true`.
 */
export function buildPostgresPoolConfig(env: PostgresEnvInput = process.env): PoolConfig {
  const isServerless = Boolean(env.VERCEL);
  const basePoolLimits: Pick<PoolConfig, 'max' | 'idleTimeoutMillis' | 'connectionTimeoutMillis'> = {
    max: isServerless ? 5 : 10,
    idleTimeoutMillis: isServerless ? 10_000 : 30_000,
    connectionTimeoutMillis: 15_000,
  };

  const sslCa =
    typeof env.DATABASE_SSL_CA === 'string' && env.DATABASE_SSL_CA.trim().length > 0
      ? env.DATABASE_SSL_CA.replace(/\\n/g, '\n').trim()
      : undefined;

  const hasProvisionedCloudSqlSocket =
    !isServerless &&
    env.DATABASE_PREFER_URL !== 'true' &&
    isCloudSqlSocketHost(env.SQL_HOST) &&
    Boolean(env.SQL_USER?.trim()) &&
    Boolean(env.SQL_DB_NAME?.trim());

  const rawDatabaseUrl =
    typeof env.DATABASE_URL === 'string'
      ? env.DATABASE_URL.trim().replace(/^["']|["']$/g, '').trim()
      : '';

  if (rawDatabaseUrl && !hasProvisionedCloudSqlSocket) {
    let normalizedConnectionString = rawDatabaseUrl;
    let sslOption: PoolConfig['ssl'] = false;

    try {
      const parsed = new URL(rawDatabaseUrl);
      const sslMode = (parsed.searchParams.get('sslmode') ?? '').toLowerCase();
      const sslParam = (parsed.searchParams.get('ssl') ?? '').toLowerCase();
      const isSupabasePooler = isSupabasePoolerHostname(parsed.hostname);
      const explicitSslOff =
        env.DATABASE_SSL === 'false' ||
        sslMode === 'disable' ||
        sslParam === 'false' ||
        sslParam === '0';
      const explicitSslOn =
        env.DATABASE_SSL === 'true' ||
        sslParam === 'true' ||
        sslParam === '1' ||
        sslMode === 'require' ||
        sslMode === 'verify-ca' ||
        sslMode === 'verify-full' ||
        sslMode === 'prefer' ||
        sslMode === 'no-verify';

      if (!explicitSslOff && (explicitSslOn || isSupabasePooler || !isLocalHostname(parsed.hostname))) {
        const explicitlyDisabledVerify =
          env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'false' || sslMode === 'no-verify';
        const explicitStrictEnv =
          env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'true' || Boolean(sslCa);
        const strictVerifyRequested = isSupabasePooler
          ? explicitStrictEnv
          : sslMode === 'verify-full' || sslMode === 'verify-ca' || explicitStrictEnv;

        if (strictVerifyRequested && !explicitlyDisabledVerify) {
          sslOption = sslCa ? { rejectUnauthorized: true, ca: sslCa } : { rejectUnauthorized: true };
        } else {
          sslOption = { rejectUnauthorized: false };
        }
      }

      // Strip conflicting SSL query parameters so pg-connection-string never clobbers `ssl`
      const paramsToDelete: string[] = ['sslmode', 'uselibpqcompat', 'ssl'];
      if (
        env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'false' ||
        isSupabasePooler ||
        (typeof sslOption === 'object' && sslOption !== null && sslOption.rejectUnauthorized === false)
      ) {
        paramsToDelete.push('sslcert', 'sslkey', 'sslrootcert');
      }

      let mutated = false;
      for (const key of paramsToDelete) {
        if (parsed.searchParams.has(key)) {
          parsed.searchParams.delete(key);
          mutated = true;
        }
      }
      if (mutated) {
        normalizedConnectionString = parsed.toString();
      }
    } catch {
      const isSupabasePooler = /pooler\.supabase\.com/i.test(rawDatabaseUrl);
      const explicitlyDisabledVerify = env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'false';
      const explicitStrictEnv =
        env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'true' || Boolean(sslCa);

      normalizedConnectionString = stripSslQueryParamsFallback(rawDatabaseUrl);

      if (env.DATABASE_SSL !== 'false') {
        sslOption =
          explicitStrictEnv && !explicitlyDisabledVerify && (!isSupabasePooler || explicitStrictEnv)
            ? sslCa
              ? { rejectUnauthorized: true, ca: sslCa }
              : { rejectUnauthorized: true }
            : { rejectUnauthorized: false };
      }
    }

    return {
      connectionString: normalizedConnectionString,
      ssl: sslOption,
      ...basePoolLimits,
    };
  }

  return {
    host: env.SQL_HOST,
    port: env.SQL_PORT ? Number(env.SQL_PORT) : undefined,
    user: env.SQL_USER,
    password: env.SQL_PASSWORD,
    database: env.SQL_DB_NAME,
    ssl:
      env.DATABASE_SSL === 'true'
        ? env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'true' || Boolean(sslCa)
          ? sslCa
            ? { rejectUnauthorized: true, ca: sslCa }
            : { rejectUnauthorized: true }
          : { rejectUnauthorized: false }
        : false,
    ...basePoolLimits,
  };
}

export const createPool = (): Pool => {
  if (!global._postgresPool) {
    global._postgresPool = new Pool(buildPostgresPoolConfig(process.env));

    global._postgresPool.on('error', (err) => {
      console.error('Unexpected error on idle SQL pool client:', err);
    });
  }
  return global._postgresPool;
};

export const getDb = (): NodePgDatabase<typeof schema> => {
  if (!global._drizzleDb) {
    const pool = createPool();
    global._drizzleDb = drizzle(pool, { schema });
  }
  return global._drizzleDb;
};

/**
 * Lazy proxy so importing src/db/index.ts never eagerly constructs a pg Pool
 * during serverless cold-start module evaluation (e.g. for /api/health).
 */
export const db: NodePgDatabase<typeof schema> = new Proxy(
  {} as NodePgDatabase<typeof schema>,
  {
    get(_target, prop, receiver) {
      const instance = getDb();
      const value = Reflect.get(instance as object, prop, receiver);
      return typeof value === 'function' ? value.bind(instance) : value;
    },
  }
);

/**
 * Cleanly closes and resets the connection pool (used by restart-persistence tests
 * to verify state survives a full pool/server teardown and cold reconnect).
 */
export async function resetPoolForRestartTest(): Promise<void> {
  if (global._postgresPool) {
    const prev = global._postgresPool;
    global._postgresPool = undefined;
    global._drizzleDb = undefined;
    await prev.end();
  }
}
