import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.ts';

declare global {
  var _postgresPool: Pool | undefined;
  var _drizzleDb: NodePgDatabase<typeof schema> | undefined;
}

export const createPool = (): Pool => {
  if (!global._postgresPool) {
    global._postgresPool = new Pool({
      host: process.env.SQL_HOST,
      user: process.env.SQL_USER,
      password: process.env.SQL_PASSWORD,
      database: process.env.SQL_DB_NAME,
      max: 10,
      connectionTimeoutMillis: 15000,
    });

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
