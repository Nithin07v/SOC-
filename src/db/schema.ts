import { relations } from 'drizzle-orm';
import {
  bigint,
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';
import type { UserRole } from '../types/auth.ts';
import type { CaseStatus, TriageReport, VipExecutive } from '../types/triage.ts';

export const organizations = pgTable('organizations', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  companyDomain: text('company_domain').notNull(),
  targetDepartment: text('target_department').notNull(),
  vipExecutives: jsonb('vip_executives').$type<VipExecutive[]>().notNull(),
  bootstrapLocked: boolean('bootstrap_locked').notNull().default(false),
  bootstrapClaimedByUid: text('bootstrap_claimed_by_uid'),
  bootstrapClaimedAt: timestamp('bootstrap_claimed_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const users = pgTable(
  'users',
  {
    uid: text('uid').primaryKey(),
    orgId: text('org_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'restrict' }),
    fullName: text('full_name').notNull(),
    email: text('email').notNull(),
    emailVerified: boolean('email_verified').notNull().default(false),
    role: text('role').$type<UserRole>().notNull().default('tier1_analyst'),
    status: text('status').$type<'active' | 'suspended'>().notNull().default('active'),
    revokedAfterSec: bigint('revoked_after_sec', { mode: 'number' }).notNull().default(0),
    isEnvManaged: boolean('is_env_managed').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    lastLoginAt: timestamp('last_login_at', { withTimezone: true }),
  },
  (table) => [
    index('idx_users_org_id').on(table.orgId),
    index('idx_users_org_role').on(table.orgId, table.role),
  ]
);

export const revokedTokens = pgTable(
  'revoked_tokens',
  {
    tokenHash: text('token_hash').primaryKey(),
    uid: text('uid').notNull(),
    expiresAtSec: bigint('expires_at_sec', { mode: 'number' }).notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('idx_revoked_tokens_expires').on(table.expiresAtSec)]
);

export const socCases = pgTable(
  'soc_cases',
  {
    id: text('id').primaryKey(),
    orgId: text('org_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'restrict' }),
    ownerUid: text('owner_uid')
      .notNull()
      .references(() => users.uid, { onDelete: 'restrict' }),
    ownerEmail: text('owner_email').notNull(),
    label: text('label').notNull(),
    headers: text('headers').notNull(),
    body: text('body').notNull(),
    fileName: text('file_name'),
    caseStatus: text('case_status').$type<CaseStatus>().notNull().default('NEW'),
    assignedToUid: text('assigned_to_uid'),
    assignedToEmail: text('assigned_to_email'),
    report: jsonb('report').$type<TriageReport>().notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index('idx_soc_cases_org_created').on(table.orgId, table.createdAt),
    index('idx_soc_cases_org_owner').on(table.orgId, table.ownerUid),
  ]
);

export const analystNotes = pgTable(
  'analyst_notes',
  {
    id: text('id').primaryKey(),
    caseId: text('case_id')
      .notNull()
      .references(() => socCases.id, { onDelete: 'cascade' }),
    orgId: text('org_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'restrict' }),
    authorUid: text('author_uid')
      .notNull()
      .references(() => users.uid, { onDelete: 'restrict' }),
    authorEmail: text('author_email').notNull(),
    authorRole: text('author_role').$type<UserRole>().notNull(),
    content: text('content').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('idx_analyst_notes_case_id').on(table.caseId)]
);

export const auditLogs = pgTable(
  'audit_logs',
  {
    id: text('id').primaryKey(),
    orgId: text('org_id').notNull(),
    timestamp: timestamp('timestamp', { withTimezone: true }).notNull().defaultNow(),
    actorEmail: text('actor_email').notNull(),
    actorRole: text('actor_role').$type<UserRole | 'anonymous' | 'system'>().notNull(),
    action: text('action').notNull(),
    target: text('target'),
    outcome: text('outcome').$type<'ALLOW' | 'DENY'>().notNull(),
    details: text('details').notNull(),
  },
  (table) => [index('idx_audit_logs_org_timestamp').on(table.orgId, table.timestamp)]
);

export const quotaEvents = pgTable(
  'quota_events',
  {
    id: text('id').primaryKey(),
    usageDate: text('usage_date').notNull(),
    tokens: integer('tokens').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index('idx_quota_events_created_at').on(table.createdAt),
    index('idx_quota_events_usage_date').on(table.usageDate),
  ]
);

export const quotaState = pgTable('quota_state', {
  key: text('key').primaryKey(),
  upstreamDailyExhaustedDate: text('upstream_daily_exhausted_date'),
  upstreamCooldownUntilMs: bigint('upstream_cooldown_until_ms', { mode: 'number' })
    .notNull()
    .default(0),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const organizationsRelations = relations(organizations, ({ many }) => ({
  users: many(users),
  cases: many(socCases),
}));

export const usersRelations = relations(users, ({ one, many }) => ({
  organization: one(organizations, {
    fields: [users.orgId],
    references: [organizations.id],
  }),
  cases: many(socCases),
  notes: many(analystNotes),
}));

export const socCasesRelations = relations(socCases, ({ one, many }) => ({
  organization: one(organizations, {
    fields: [socCases.orgId],
    references: [organizations.id],
  }),
  owner: one(users, {
    fields: [socCases.ownerUid],
    references: [users.uid],
  }),
  notes: many(analystNotes),
}));

export const analystNotesRelations = relations(analystNotes, ({ one }) => ({
  socCase: one(socCases, {
    fields: [analystNotes.caseId],
    references: [socCases.id],
  }),
  author: one(users, {
    fields: [analystNotes.authorUid],
    references: [users.uid],
  }),
}));
