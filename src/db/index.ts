import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool, type PoolConfig } from 'pg';
import * as schema from './schema.ts';

declare global {
  var _postgresPool: Pool | undefined;
  var _drizzleDb: NodePgDatabase<typeof schema> | undefined;
}

export interface PostgresEnvInput {
  DATABASE_URL?: string;
  DATABASE_SSL?: string;
  DATABASE_SSL_REJECT_UNAUTHORIZED?: string;
  SQL_HOST?: string;
  SQL_PORT?: string;
  SQL_USER?: string;
  SQL_PASSWORD?: string;
  SQL_DB_NAME?: string;
  VERCEL?: string;
}

function isLocalHostname(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return (
    normalized === 'localhost' ||
    normalized === '127.0.0.1' ||
    normalized === '::1' ||
    normalized.startsWith('/cloudsql/')
  );
}

/**
 * Builds PostgreSQL connection pool configuration supporting both standard DATABASE_URL
 * (Vercel / Neon / Supabase / localhost) and Google AI Studio Cloud SQL SQL_* variables.
 */
export function buildPostgresPoolConfig(env: PostgresEnvInput = process.env): PoolConfig {
  const isServerless = Boolean(env.VERCEL);
  const basePoolLimits: Pick<PoolConfig, 'max' | 'idleTimeoutMillis' | 'connectionTimeoutMillis'> = {
    max: isServerless ? 5 : 10,
    idleTimeoutMillis: isServerless ? 10_000 : 30_000,
    connectionTimeoutMillis: 15_000,
  };

  const rawDatabaseUrl = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  if (rawDatabaseUrl) {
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
        sslMode === 'prefer';

      if (!explicitSslOff && (explicitSslOn || !isLocalHostname(parsed.hostname))) {
        sslOption =
          env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'false' || sslMode === 'no-verify'
            ? { rejectUnauthorized: false }
            : { rejectUnauthorized: true };
      }
    } catch {
      // Fall back to standard TLS if URL parsing fails on custom connection strings
      if (env.DATABASE_SSL !== 'false') {
        sslOption = { rejectUnauthorized: env.DATABASE_SSL_REJECT_UNAUTHORIZED !== 'false' };
      }
    }

    return {
      connectionString: rawDatabaseUrl,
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
        ? { rejectUnauthorized: env.DATABASE_SSL_REJECT_UNAUTHORIZED !== 'false' }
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
