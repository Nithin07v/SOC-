import crypto from 'node:crypto';
import { eq, gte, lt } from 'drizzle-orm';
import { getDb } from '../src/db/index.ts';
import { quotaEvents, quotaState } from '../src/db/schema.ts';
import type { QuotaExhaustedReason, QuotaSnapshot } from '../src/types/triage.ts';

// Configured Gemini API Quota Guardrails
export const RPM_LIMIT = 5; // 5 requests per minute
export const TPM_LIMIT = 200_000; // 200K input tokens per minute
export const RPD_LIMIT = 20; // 20 requests per day

const GLOBAL_QUOTA_STATE_KEY = 'global';

export function getTodayKey(now = Date.now()): string {
  return new Date(now).toISOString().slice(0, 10);
}

async function ensureQuotaStateRow(): Promise<typeof quotaState.$inferSelect> {
  const db = getDb();
  await db
    .insert(quotaState)
    .values({
      key: GLOBAL_QUOTA_STATE_KEY,
      upstreamDailyExhaustedDate: null,
      upstreamCooldownUntilMs: 0,
    })
    .onConflictDoNothing({ target: quotaState.key });

  const [row] = await db
    .select()
    .from(quotaState)
    .where(eq(quotaState.key, GLOBAL_QUOTA_STATE_KEY))
    .limit(1);

  return (
    row ?? {
      key: GLOBAL_QUOTA_STATE_KEY,
      upstreamDailyExhaustedDate: null,
      upstreamCooldownUntilMs: 0,
      updatedAt: new Date(),
    }
  );
}

async function readWindowStats(now = Date.now()): Promise<{
  rpmUsed: number;
  tpmUsed: number;
  dailyRequestCount: number;
  oldestMinuteEventMs: number | null;
  upstreamDailyExhaustedDate: string | null;
  upstreamCooldownUntilMs: number;
}> {
  const db = getDb();
  const today = getTodayKey(now);
  const minuteCutoff = new Date(now - 60_000);

  const [stateRow, todayEvents, minuteEvents] = await Promise.all([
    ensureQuotaStateRow(),
    db.select({ id: quotaEvents.id }).from(quotaEvents).where(eq(quotaEvents.usageDate, today)),
    db
      .select({
        tokens: quotaEvents.tokens,
        createdAt: quotaEvents.createdAt,
      })
      .from(quotaEvents)
      .where(gte(quotaEvents.createdAt, minuteCutoff)),
  ]);

  let tpmUsed = 0;
  let oldestMinuteEventMs: number | null = null;
  for (const ev of minuteEvents) {
    tpmUsed += ev.tokens;
    const ts = ev.createdAt instanceof Date ? ev.createdAt.getTime() : new Date(ev.createdAt).getTime();
    if (oldestMinuteEventMs === null || ts < oldestMinuteEventMs) {
      oldestMinuteEventMs = ts;
    }
  }

  return {
    rpmUsed: minuteEvents.length,
    tpmUsed,
    dailyRequestCount: todayEvents.length,
    oldestMinuteEventMs,
    upstreamDailyExhaustedDate: stateRow.upstreamDailyExhaustedDate,
    upstreamCooldownUntilMs: stateRow.upstreamCooldownUntilMs,
  };
}

export async function getQuotaSnapshot(now = Date.now()): Promise<QuotaSnapshot> {
  try {
    const stats = await readWindowStats(now);
    const today = getTodayKey(now);
    const dailyExhausted =
      stats.dailyRequestCount >= RPD_LIMIT || stats.upstreamDailyExhaustedDate === today;

    let cooldownSeconds = 0;
    if (stats.upstreamCooldownUntilMs > now) {
      cooldownSeconds = Math.max(
        cooldownSeconds,
        Math.ceil((stats.upstreamCooldownUntilMs - now) / 1000)
      );
    }
    if (stats.rpmUsed >= RPM_LIMIT && stats.oldestMinuteEventMs !== null) {
      const waitMs = 60_000 - (now - stats.oldestMinuteEventMs);
      if (waitMs > 0) {
        cooldownSeconds = Math.max(cooldownSeconds, Math.ceil(waitMs / 1000));
      }
    }

    return {
      rpmUsed: stats.rpmUsed,
      rpmLimit: RPM_LIMIT,
      rpdUsed: dailyExhausted ? RPD_LIMIT : stats.dailyRequestCount,
      rpdLimit: RPD_LIMIT,
      tpmUsed: stats.tpmUsed,
      tpmLimit: TPM_LIMIT,
      dailyExhausted,
      cooldownSeconds,
    };
  } catch (error) {
    console.error('[SOC Quota DB Error] getQuotaSnapshot:', error);
    throw new Error('Failed to load quota metrics. Please try again later.', { cause: error });
  }
}

export async function checkQuotaAllowance(
  estimatedTokens: number,
  now = Date.now()
): Promise<{
  allowed: boolean;
  reason: QuotaExhaustedReason;
  retryAfterSeconds: number;
  message: string;
}> {
  const stats = await readWindowStats(now);
  const today = getTodayKey(now);

  if (stats.dailyRequestCount >= RPD_LIMIT || stats.upstreamDailyExhaustedDate === today) {
    return {
      allowed: false,
      reason: 'DAILY',
      retryAfterSeconds: 0,
      message: `Daily Gemini API quota exhausted (${RPD_LIMIT} requests/day limit reached). Displaying a complete Local Rule-Based Forensic Report with all extracted headers, IoCs, and SIEM hunt queries until your daily quota resets.`,
    };
  }

  if (stats.upstreamCooldownUntilMs > now) {
    const waitSec = Math.ceil((stats.upstreamCooldownUntilMs - now) / 1000);
    return {
      allowed: false,
      reason: 'PER_MINUTE',
      retryAfterSeconds: waitSec,
      message: `Gemini API per-minute rate limit active (${RPM_LIMIT} req/min). Showing Local Rule-Based Fallback Report — AI analysis can be retried in ${waitSec}s.`,
    };
  }

  if (stats.rpmUsed >= RPM_LIMIT && stats.oldestMinuteEventMs !== null) {
    const waitSec = Math.max(
      1,
      Math.ceil((60_000 - (now - stats.oldestMinuteEventMs)) / 1000)
    );
    return {
      allowed: false,
      reason: 'PER_MINUTE',
      retryAfterSeconds: waitSec,
      message: `Per-minute Gemini request limit reached (${RPM_LIMIT} requests/min). Showing Local Rule-Based Fallback Report — retry with AI in ${waitSec}s.`,
    };
  }

  if (stats.tpmUsed + estimatedTokens > TPM_LIMIT) {
    const oldest = stats.oldestMinuteEventMs ?? now;
    const waitSec = Math.max(1, Math.ceil((60_000 - (now - oldest)) / 1000));
    return {
      allowed: false,
      reason: 'TOKENS_PER_MINUTE',
      retryAfterSeconds: waitSec,
      message: `Input token rate limit reached (200K tokens/min). Showing Local Rule-Based Fallback Report — retry with AI in ${waitSec}s.`,
    };
  }

  return { allowed: true, reason: 'NONE', retryAfterSeconds: 0, message: '' };
}

export async function recordGeminiUsage(
  estimatedTokens: number,
  now = Date.now()
): Promise<void> {
  try {
    const db = getDb();
    const today = getTodayKey(now);
    const pruneBefore = new Date(now - 7 * 24 * 60 * 60 * 1000);

    await db.insert(quotaEvents).values({
      id: crypto.randomUUID(),
      usageDate: today,
      tokens: Math.max(0, Math.round(estimatedTokens)),
      createdAt: new Date(now),
    });

    // Opportunistically prune quota events older than 7 days
    await db.delete(quotaEvents).where(lt(quotaEvents.createdAt, pruneBefore));
  } catch (error) {
    console.error('[SOC Quota DB Error] recordGeminiUsage:', error);
    throw new Error('Failed to record API quota usage.', { cause: error });
  }
}

export async function classifyAndPersist429Error(
  message: string,
  now = Date.now()
): Promise<{
  reason: QuotaExhaustedReason;
  retryAfterSeconds: number;
  userMessage: string;
}> {
  const db = getDb();
  const lower = message.toLowerCase();
  const isPerMinuteExplicit = /per\s*minute|rpm|tpm|tokens\s*per\s*minute/i.test(lower);
  const isDaily =
    !isPerMinuteExplicit &&
    /per\s*day|daily|requestsperday|rpd|day\s+limit/i.test(lower);

  await ensureQuotaStateRow();

  if (isDaily) {
    const today = getTodayKey(now);
    await db
      .update(quotaState)
      .set({ upstreamDailyExhaustedDate: today, updatedAt: new Date(now) })
      .where(eq(quotaState.key, GLOBAL_QUOTA_STATE_KEY));

    return {
      reason: 'DAILY',
      retryAfterSeconds: 0,
      userMessage: `Daily Gemini API quota exhausted (${RPD_LIMIT} requests/day limit reached on upstream API). All locally extracted headers, defanged IoCs, and SIEM hunt queries are preserved in this Local Rule-Based Fallback Report until your daily quota resets.`,
    };
  }

  const retryMatch = message.match(/retry(?:\s+in|\s+after)?\s*(\d+(?:\.\d+)?)\s*s/i);
  const parsedSeconds = retryMatch ? Math.ceil(Number(retryMatch[1])) : 60;
  const retryAfterSeconds = Math.max(10, Math.min(120, parsedSeconds || 60));
  const cooldownUntilMs = now + retryAfterSeconds * 1000;

  await db
    .update(quotaState)
    .set({ upstreamCooldownUntilMs: cooldownUntilMs, updatedAt: new Date(now) })
    .where(eq(quotaState.key, GLOBAL_QUOTA_STATE_KEY));

  const isTokenLimit = /token|tpm/i.test(lower);
  return {
    reason: isTokenLimit ? 'TOKENS_PER_MINUTE' : 'PER_MINUTE',
    retryAfterSeconds,
    userMessage: isTokenLimit
      ? `Gemini input token quota reached (HTTP 429 RESOURCE_EXHAUSTED, 200K tokens/min limit). All extracted evidence is preserved in this Local Rule-Based Fallback Report — retry with AI in ${retryAfterSeconds}s.`
      : `Gemini per-minute request quota reached (HTTP 429 RESOURCE_EXHAUSTED, ${RPM_LIMIT} req/min limit). All extracted evidence is preserved in this Local Rule-Based Fallback Report — retry with AI in ${retryAfterSeconds}s.`,
  };
}
