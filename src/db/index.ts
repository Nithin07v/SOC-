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
 * TLS handling for DATABASE_URL follows standard PostgreSQL libpq semantics:
 * - `sslmode=verify-full` / `verify-ca`, `DATABASE_SSL_REJECT_UNAUTHORIZED=true`, or `DATABASE_SSL_CA`
 *   enforce strict CA certificate verification (`rejectUnauthorized: true`).
 * - `sslmode=require` / `prefer` / `no-verify` or remote managed Postgres URLs without `verify-*`
 *   encrypt the connection with `rejectUnauthorized: false` so providers using private/self-signed
 *   CA chains (e.g. Supabase poolers, Heroku, Render, Aiven, Cloud SQL) connect without failing
 *   `Error: self-signed certificate in certificate chain`.
 * - Strips `sslmode` from the normalized `connectionString` so `pg@8.x` (`pg-connection-string`)
 *   does not overwrite the explicit `ssl` object with `ssl: {}` (`rejectUnauthorized: true`).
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
      const explicitSslOff = env.DATABASE_SSL === 'false' || sslMode === 'disable';
      const explicitSslOn =
        env.DATABASE_SSL === 'true' ||
        sslMode === 'require' ||
        sslMode === 'verify-ca' ||
        sslMode === 'verify-full' ||
        sslMode === 'prefer' ||
        sslMode === 'no-verify';

      if (!explicitSslOff && (explicitSslOn || !isLocalHostname(parsed.hostname))) {
        const strictVerifyRequested =
          sslMode === 'verify-full' ||
          sslMode === 'verify-ca' ||
          env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'true' ||
          Boolean(sslCa);
        const explicitlyDisabledVerify =
          env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'false' || sslMode === 'no-verify';

        if (strictVerifyRequested && !explicitlyDisabledVerify) {
          sslOption = sslCa ? { rejectUnauthorized: true, ca: sslCa } : { rejectUnauthorized: true };
        } else {
          sslOption = { rejectUnauthorized: false };
        }
      }

      // Strip sslmode / uselibpqcompat so pg-connection-string does not clobber `ssl` with `{}`
      if (parsed.searchParams.has('sslmode') || parsed.searchParams.has('uselibpqcompat')) {
        parsed.searchParams.delete('sslmode');
        parsed.searchParams.delete('uselibpqcompat');
        normalizedConnectionString = parsed.toString();
      }
    } catch {
      if (env.DATABASE_SSL !== 'false') {
        sslOption =
          env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'true' || Boolean(sslCa)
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

export const db = getDb();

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
