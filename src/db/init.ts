import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Pool } from 'pg';
import { buildPostgresPoolConfig, createPool } from './index.ts';

declare const __VERCEL_SERVERLESS_BUNDLE__: boolean;

/**
 * Idempotent PostgreSQL schema initialization script matching src/db/schema.ts.
 * Safe to run repeatedly on Vercel Postgres, Neon, Supabase, Cloud SQL, or localhost
 * without dropping or overwriting existing records.
 */
const SCHEMA_DDL_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS "organizations" (
    "id" text PRIMARY KEY NOT NULL,
    "name" text NOT NULL,
    "company_domain" text NOT NULL,
    "target_department" text NOT NULL,
    "vip_executives" jsonb NOT NULL,
    "bootstrap_locked" boolean DEFAULT false NOT NULL,
    "bootstrap_claimed_by_uid" text,
    "bootstrap_claimed_at" timestamp with time zone,
    "created_at" timestamp with time zone DEFAULT now() NOT NULL,
    "updated_at" timestamp with time zone DEFAULT now() NOT NULL
  );`,

  `CREATE TABLE IF NOT EXISTS "users" (
    "uid" text PRIMARY KEY NOT NULL,
    "org_id" text NOT NULL REFERENCES "organizations"("id") ON DELETE RESTRICT,
    "full_name" text NOT NULL,
    "email" text NOT NULL,
    "email_verified" boolean DEFAULT false NOT NULL,
    "role" text DEFAULT 'tier1_analyst' NOT NULL,
    "status" text DEFAULT 'active' NOT NULL,
    "revoked_after_sec" bigint DEFAULT 0 NOT NULL,
    "is_env_managed" boolean DEFAULT false NOT NULL,
    "created_at" timestamp with time zone DEFAULT now() NOT NULL,
    "last_login_at" timestamp with time zone
  );`,
  `CREATE INDEX IF NOT EXISTS "idx_users_org_id" ON "users" ("org_id");`,
  `CREATE INDEX IF NOT EXISTS "idx_users_org_role" ON "users" ("org_id", "role");`,

  `CREATE TABLE IF NOT EXISTS "revoked_tokens" (
    "token_hash" text PRIMARY KEY NOT NULL,
    "uid" text NOT NULL,
    "expires_at_sec" bigint NOT NULL,
    "revoked_at" timestamp with time zone DEFAULT now() NOT NULL
  );`,
  `CREATE INDEX IF NOT EXISTS "idx_revoked_tokens_expires" ON "revoked_tokens" ("expires_at_sec");`,

  `CREATE TABLE IF NOT EXISTS "soc_cases" (
    "id" text PRIMARY KEY NOT NULL,
    "org_id" text NOT NULL REFERENCES "organizations"("id") ON DELETE RESTRICT,
    "owner_uid" text NOT NULL REFERENCES "users"("uid") ON DELETE RESTRICT,
    "owner_email" text NOT NULL,
    "label" text NOT NULL,
    "headers" text NOT NULL,
    "body" text NOT NULL,
    "file_name" text,
    "case_status" text DEFAULT 'NEW' NOT NULL,
    "assigned_to_uid" text,
    "assigned_to_email" text,
    "report" jsonb NOT NULL,
    "created_at" timestamp with time zone DEFAULT now() NOT NULL,
    "updated_at" timestamp with time zone DEFAULT now() NOT NULL
  );`,
  `ALTER TABLE "soc_cases" ADD COLUMN IF NOT EXISTS "case_status" text DEFAULT 'NEW' NOT NULL;`,
  `ALTER TABLE "soc_cases" ADD COLUMN IF NOT EXISTS "assigned_to_uid" text;`,
  `ALTER TABLE "soc_cases" ADD COLUMN IF NOT EXISTS "assigned_to_email" text;`,
  `CREATE INDEX IF NOT EXISTS "idx_soc_cases_org_created" ON "soc_cases" ("org_id", "created_at");`,
  `CREATE INDEX IF NOT EXISTS "idx_soc_cases_org_owner" ON "soc_cases" ("org_id", "owner_uid");`,

  `CREATE TABLE IF NOT EXISTS "analyst_notes" (
    "id" text PRIMARY KEY NOT NULL,
    "case_id" text NOT NULL REFERENCES "soc_cases"("id") ON DELETE CASCADE,
    "org_id" text NOT NULL REFERENCES "organizations"("id") ON DELETE RESTRICT,
    "author_uid" text NOT NULL REFERENCES "users"("uid") ON DELETE RESTRICT,
    "author_email" text NOT NULL,
    "author_role" text NOT NULL,
    "content" text NOT NULL,
    "created_at" timestamp with time zone DEFAULT now() NOT NULL
  );`,
  `CREATE INDEX IF NOT EXISTS "idx_analyst_notes_case_id" ON "analyst_notes" ("case_id");`,

  `CREATE TABLE IF NOT EXISTS "audit_logs" (
    "id" text PRIMARY KEY NOT NULL,
    "org_id" text NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    "actor_email" text NOT NULL,
    "actor_role" text NOT NULL,
    "action" text NOT NULL,
    "target" text,
    "outcome" text NOT NULL,
    "details" text NOT NULL
  );`,
  `CREATE INDEX IF NOT EXISTS "idx_audit_logs_org_timestamp" ON "audit_logs" ("org_id", "timestamp");`,

  `CREATE TABLE IF NOT EXISTS "quota_events" (
    "id" text PRIMARY KEY NOT NULL,
    "usage_date" text NOT NULL,
    "tokens" integer NOT NULL,
    "created_at" timestamp with time zone DEFAULT now() NOT NULL
  );`,
  `CREATE INDEX IF NOT EXISTS "idx_quota_events_created_at" ON "quota_events" ("created_at");`,
  `CREATE INDEX IF NOT EXISTS "idx_quota_events_usage_date" ON "quota_events" ("usage_date");`,

  `CREATE TABLE IF NOT EXISTS "quota_state" (
    "key" text PRIMARY KEY NOT NULL,
    "upstream_daily_exhausted_date" text,
    "upstream_cooldown_until_ms" bigint DEFAULT 0 NOT NULL,
    "updated_at" timestamp with time zone DEFAULT now() NOT NULL
  );`,
];

/**
 * Detects PostgreSQL undefined_table (42P01) or undefined_column (42703) errors
 * wrapped inside DrizzleQueryError / cause chains.
 */
export function isUndefinedSchemaError(error: unknown): boolean {
  let cursor: unknown = error;
  for (let depth = 0; depth < 8 && cursor && typeof cursor === 'object'; depth++) {
    const rec = cursor as { code?: unknown; message?: unknown; cause?: unknown };
    if (rec.code === '42P01' || rec.code === '42703') {
      return true;
    }
    if (
      typeof rec.message === 'string' &&
      /relation ".*" does not exist|column ".*" does not exist/i.test(rec.message)
    ) {
      return true;
    }
    cursor = rec.cause;
  }
  return false;
}

let inFlightSchemaInit: Promise<void> | null = null;

/**
 * Lazily runs idempotent CREATE TABLE IF NOT EXISTS / ADD COLUMN IF NOT EXISTS
 * statements on the active connection pool ONLY when a runtime query encounters a
 * missing table/column on a freshly provisioned database (e.g., new Vercel/Supabase/Neon DB).
 */
export async function ensureSchemaReadyOnDemand(): Promise<void> {
  if (inFlightSchemaInit) {
    return inFlightSchemaInit;
  }

  inFlightSchemaInit = (async () => {
    const pool = createPool();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const statement of SCHEMA_DDL_STATEMENTS) {
        await client.query(statement);
      }
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  })();

  try {
    await inFlightSchemaInit;
  } finally {
    inFlightSchemaInit = null;
  }
}

export async function initDatabaseSchema(): Promise<void> {
  const hasCloudSqlSocket =
    !process.env.VERCEL &&
    process.env.DATABASE_PREFER_URL !== 'true' &&
    Boolean(
      process.env.SQL_HOST?.trim().startsWith('/app/cloudsql/') ||
        process.env.SQL_HOST?.trim().startsWith('/cloudsql/')
    );

  const migrationEnv =
    process.env.DATABASE_URL && !hasCloudSqlSocket
      ? process.env
      : {
          ...process.env,
          SQL_USER: process.env.SQL_ADMIN_USER || process.env.SQL_USER,
          SQL_PASSWORD: process.env.SQL_ADMIN_PASSWORD || process.env.SQL_PASSWORD,
        };

  const pool = new Pool(buildPostgresPoolConfig(migrationEnv));
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (const statement of SCHEMA_DDL_STATEMENTS) {
      await client.query(statement);
    }
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
    await pool.end();
  }
}

if (typeof __VERCEL_SERVERLESS_BUNDLE__ === 'undefined' && !process.env.VERCEL) {
  const __filename = fileURLToPath(import.meta.url);
  const isDirectRun =
    Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(__filename);

  if (isDirectRun) {
    import('dotenv/config')
      .then(() => initDatabaseSchema())
      .then(() => {
        console.log('[SOC DB Init] PostgreSQL schema verified and ready.');
      })
      .catch((err) => {
        console.error('[SOC DB Init] Failed to initialize PostgreSQL schema:', err);
        process.exit(1);
      });
  }
}
