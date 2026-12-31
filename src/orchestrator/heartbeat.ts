import { existsSync } from "fs";
import path from "path";
import { isSkillOff, skillOffMessage } from "../security/unsupervisedSkills.js";
import { pathToFileURL } from "url";
import { randomUUID } from "crypto";
import { Message, SkillMeta } from "../types.js";
import { runAgentLoop } from "./agentLoop.js";
import { callLLM } from "../llm/router.js";
import { scanContext, formatSnapshot } from "./contextScanner.js";
import { getDb } from "../db.js";
import { listJobs, getJob } from "./heartbeatStore.js";
import { checkSafe } from "../security/safetySpine.js";
import { auditLogger } from "../security/auditLog.js";
import { checkLLMQuota } from "../security/quotaTracker.js";

/* ────────── Triage log ────────── */

interface TriageLogEntry {
  ts: number;
  job: string;
  mode: string;
  acted: boolean;
  reason: string;
  prompt: string | null;
  durationMs: number;
  result?: string | null;
  error?: string;
}

function logTriage(entry: TriageLogEntry): void {
  try {
    const db = getDb();
    db.prepare(`
      INSERT INTO heartbeat_triage (ts, job, mode, acted, reason, prompt, duration_ms, result, error)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      entry.ts, entry.job, entry.mode, entry.acted ? 1 : 0,
      entry.reason, entry.prompt ?? null, entry.durationMs,
      entry.result ?? null, entry.error ?? null,
    );
  } catch {}
}

/* ────────── Stall tracker ────────── */

interface JobHealth {
  intervalMs: number;
  lastRunTs: number | null;
  lastSuccessTs: number | null;
  lastErrorTs: number | null;
  lastError: string | null;
  consecutiveFailures: number;
}
const jobHealth = new Map<string, JobHealth>();

function recordRun(name: string, intervalMs: number, ok: boolean, error?: string): void {
  const cur = jobHealth.get(name) ?? {
    intervalMs, lastRunTs: null, lastSuccessTs: null, lastErrorTs: null,
    lastError: null, consecutiveFailures: 0,
  };
  cur.intervalMs = intervalMs;
  cur.lastRunTs = Date.now();
  if (ok) {
    cur.lastSuccessTs = cur.lastRunTs;
    cur.consecutiveFailures = 0;
    cur.lastError = null;
  } else {
    cur.lastErrorTs = cur.lastRunTs;
    cur.lastError = error ?? "unknown";
    cur.consecutiveFailures++;
  }
  jobHealth.set(name, cur);
}

export interface HeartbeatJobStatus {
  name: string;
  intervalMs: number;
  lastRunTs: number | null;
  lastSuccessTs: number | null;
  lastErrorTs: number | null;
  lastError: string | null;
  consecutiveFailures: number;
  stalled: boolean;
  stallReason?: string;
}

const STALL_INTERVAL_FACTOR = Number(process.env.HEARTBEAT_STALL_FACTOR) || 3;
const STALL_FAILURE_THRESHOLD = Number(process.env.HEARTBEAT_STALL_FAILURES) || 5;

/**
 * Snapshot of per-job liveness. A job is `stalled` when either:
 *   - it has never produced a successful run AND missed at least one tick, or
 *   - the last success is older than `intervalMs * STALL_INTERVAL_FACTOR`, or
 *   - it has failed `STALL_FAILURE_THRESHOLD` consecutive times.
 *
 * Override the thresholds via HEARTBEAT_STALL_FACTOR / HEARTBEAT_STALL_FAILURES.
 */
export function getHeartbeatHealth(): HeartbeatJobStatus[] {
  const now = Date.now();
  const out: HeartbeatJobStatus[] = [];
  for (const [name, h] of jobHealth) {
    let stalled = false;
    let reason: string | undefined;
    if (h.consecutiveFailures >= STALL_FAILURE_THRESHOLD) {
      stalled = true;
      reason = `${h.consecutiveFailures} consecutive failures`;
    } else if (h.lastSuccessTs == null && h.lastRunTs != null) {
      stalled = true;
      reason = `no successful run yet (${h.consecutiveFailures} failure(s))`;
    } else if (h.lastSuccessTs != null) {
      const since = now - h.lastSuccessTs;
      const limit = h.intervalMs * STALL_INTERVAL_FACTOR;
      if (since > limit) {
        stalled = true;
        reason = `last success ${Math.round(since / 60_000)}m ago (>${STALL_INTERVAL_FACTOR}× interval)`;
      }
    }
    out.push({
      name,
      intervalMs: h.intervalMs,
      lastRunTs: h.lastRunTs,
      lastSuccessTs: h.lastSuccessTs,
      lastErrorTs: h.lastErrorTs,
      lastError: h.lastError,
      consecutiveFailures: h.consecutiveFailures,
      stalled,
      ...(reason ? { stallReason: reason } : {}),
    });
  }
  return out;
}

/* ────────── cron_skill and reminder_skill integration ────────── */

/** What the two skills hand over when asked what is due. */
export interface ScheduleSources {
  checkDueJobs?: () => Promise<any[]>;
  takeDueReminders?: () => Promise<{ id: string; message: string; dueAt: string }[]>;
}

const sources: ScheduleSources = {};

async function loadSkillExport(skills: SkillMeta[], skill: string, name: keyof ScheduleSources): Promise<void> {
  if (sources[name]) return;
  try {
    const dirs = [
      path.join(process.cwd(), "dist", "skills", skill),
      path.join(process.cwd(), "skills", skill),
      // The packaged desktop app keeps its skills outside the working folder.
      skills.find(s => s.name === skill)?.path,
    ];
    const target = dirs.filter((d): d is string => !!d).map(d => path.join(d, "index.js")).find(p => existsSync(p));
    if (!target) return;
    // Use file:// URL for cross-platform ESM dynamic import compatibility
    const mod = await import(pathToFileURL(target).href);
    if (mod?.[name]) sources[name] = mod[name];
  } catch (err) {
    console.warn(`Failed to load ${skill}: ${(err as Error).message}`);
  }
}

/**
 * Run what is due now: reminders, then cron jobs. Everything that ran is
 * recorded, so it shows under Recent Runs on the Heartbeat page. One job that
 * fails does not stop the others.
 */
export async function runScheduledChecks(
  skills: SkillMeta[],
  getApiKey: () => string,
  due: ScheduleSources,
  onResult?: (job: HeartbeatJob, result: any) => void
): Promise<void> {
  const record = (job: string, reason: string, prompt: string, startMs: number, result: string | null, error?: string) =>
    logTriage({
      ts: Date.now(), job, mode: "fixed", acted: true, reason, prompt: prompt.slice(0, 5000),
      durationMs: Date.now() - startMs, result: result?.slice(0, 5000) ?? null, error,
    });

  try {
    const reminders = (await due.takeDueReminders?.()) ?? [];
    if (reminders.length > 0) {
      // One entry however many there are: after a long pause a pile of old
      // reminders must not push every other run off the page.
      const text = reminders.map(r => `${r.message} (due ${new Date(r.dueAt).toLocaleString()})`).join("\n");
      console.log(`Reminder: ${text}`);
      record("reminder", reminders.length === 1 ? reminders[0].message : `${reminders.length} reminders due`, "", Date.now(), text);
    }
  } catch (err: any) {
    console.error(`Reminder check failed: ${err.message}`);
  }

  let dueJobs: any[] = [];
  try {
    dueJobs = (await due.checkDueJobs?.()) ?? [];
  } catch (err: any) {
    console.error(`Cron check failed: ${err.message}`);
  }
  for (const dueJob of dueJobs) {
    const startMs = Date.now();
    const label = `cron: ${dueJob.name}`;
    if (dueJob.taskType === "skill_call" && dueJob.skillName) {
      const prompt = `Run the ${dueJob.skillName} skill with these arguments: ${JSON.stringify(dueJob.skillArgs ?? {})}`;
      try {
        // The skill may be gone since, or the job may be from before names were checked.
        if (!skills.some(s => s.name === dueJob.skillName && s.execute)) {
          throw new Error(`the skill "${dueJob.skillName}" is not installed or could not be loaded`);
        }
        if (isSkillOff(dueJob.skillName)) throw new Error(skillOffMessage(dueJob.skillName));
        // Channel "heartbeat" is what the trading gate blocks: a scheduled
        // job cannot trade unless HYPERLIQUID_ALLOW_AUTONOMOUS=true.
        const msg: Message = { id: `cron-${randomUUID()}`, channel: "heartbeat", userId: "system", text: prompt, ts: Date.now() };
        // In a session of its own, so it neither reads nor adds to your chats.
        const result = await runAgentLoop(msg, skills, getApiKey(), { sessionId: `cron-${dueJob.id ?? dueJob.name}` });
        console.log(`Cron "${dueJob.name}" (skill_call): ${result.final ?? "(no output)"}`);
        record(label, "cron schedule", prompt, startMs, result.final ?? null);
      } catch (err: any) {
        console.error(`Cron "${dueJob.name}" failed: ${err.message}`);
        record(label, "cron schedule", prompt, startMs, null, err.message);
      }
    } else if (dueJob.taskType === "message" && dueJob.message) {
      console.log(`Cron "${dueJob.name}" (message): ${dueJob.message}`);
      record(label, dueJob.message, "", startMs, dueJob.message);
      onResult?.({ name: dueJob.name, cron: "cron_skill", prompt: dueJob.message }, { final: dueJob.message });
    }
  }
}

export interface HeartbeatJob {
  name: string;
  cron: string; // simplified: "every <N>m" or "every <N>h" or "every <N>s"
  prompt: string; // for fixed mode: the prompt to send; for smart mode: the goal/role description
  enabled?: boolean;
  mode?: "fixed" | "smart"; // default: "fixed"
  scanWindowMs?: number; // how far back to look for smart mode (default: 2 hours)
}

interface ParsedSchedule {
  intervalMs: number;
}

interface TriageResult {
  act: boolean;
  reason: string;
  prompt: string | null;
}

function parseCron(cron: string): ParsedSchedule {
  const match = cron.match(/^every\s+(\d+)\s*(m|h|s)$/i);
  if (!match) throw new Error(`Invalid cron format "${cron}". Use "every <N>m", "every <N>h", or "every <N>s".`);
  const value = parseInt(match[1], 10);
  if (value < 1) throw new Error(`Invalid cron format "${cron}": the number must be 1 or more.`);
  const unit = match[2].toLowerCase();
  const multipliers: Record<string, number> = { s: 1000, m: 60_000, h: 3_600_000 };
  const intervalMs = value * multipliers[unit];
  if (!Number.isSafeInteger(intervalMs)) throw new Error(`Invalid cron format "${cron}": the number is too large.`);
  return { intervalMs };
}

// The longest delay a Node timer can hold, about 24.8 days. Node runs a timer
// set for longer after 1 ms instead, over and over.
const MAX_TIMER_MS = 2 ** 31 - 1;

/** Call `run` every `intervalMs`, however long that is. Returns the function that stops it. */
export function repeatEvery(intervalMs: number, run: () => void): () => void {
  if (intervalMs <= MAX_TIMER_MS) {
    const timer = setInterval(run, intervalMs);
    timer.unref();
    return () => clearInterval(timer);
  }
  let left = intervalMs;
  let timer: NodeJS.Timeout;
  const wait = () => {
    const step = Math.min(left, MAX_TIMER_MS);
    timer = setTimeout(() => {
      left -= step;
      const due = left <= 0;
      if (due) left = intervalMs;
      wait();
      if (due) run();
    }, step);
    timer.unref();
  };
  wait();
  return () => clearTimeout(timer);
}

/**
 * Why a job's schedule cannot be used, or null when it can. A job saved with
 * a schedule the parser refuses would be listed as on and never run.
 */
export function scheduleError(cron: unknown): string | null {
  if (typeof cron !== "string") return `cron must be text such as "every 30m".`;
  try {
    parseCron(cron);
    return null;
  } catch (err: any) {
    return err.message;
  }
}

/** Load enabled heartbeat jobs from SQLite. */
export function loadHeartbeatConfig(): HeartbeatJob[] {
  return listJobs(true);
}

const TRIAGE_SYSTEM_PROMPT = `You are a proactive AI agent's heartbeat triage system. Your job is to look at a snapshot of recent activity and decide whether the agent should take action.

You will receive:
1. A context snapshot showing recent sessions, errors, tool usage, and logs
2. The agent's goal/role description

Respond with ONLY valid JSON (no markdown, no code fences):
{
  "act": true or false,
  "reason": "brief explanation of why you decided to act or not",
  "prompt": "if act is true, the specific prompt the agent should execute. if false, null"
}

Guidelines for deciding to act:
- ACT if there are unresolved errors that could be investigated or fixed
- ACT if a user asked a question that wasn't fully answered
- ACT if there's a pattern of repeated failures worth addressing
- ACT if the agent's goal requires periodic proactive work (monitoring, summarizing, etc.)
- DO NOT ACT if everything looks normal and there's nothing meaningful to do
- DO NOT ACT if the only activity is the heartbeat's own previous runs
- Prefer doing nothing over generating noise — only act when there's genuine value`;

/**
 * Run the triage phase: scan context and ask the LLM if action is needed.
 */
async function triageSmartJob(job: HeartbeatJob, apiKey: string): Promise<TriageResult> {
  const windowMs = job.scanWindowMs ?? 2 * 3_600_000;
  const snapshot = scanContext(windowMs);
  const contextStr = formatSnapshot(snapshot);

  const messages = [
    { role: "system" as const, content: TRIAGE_SYSTEM_PROMPT },
    {
      role: "user" as const,
      content: `## Agent Goal\n${job.prompt}\n\n## Context Snapshot\n${contextStr}`
    }
  ];

  // The look before deciding is a model call like any other: it counts towards
  // the same hourly limit as the runs themselves.
  const quota = checkLLMQuota("system");
  if (!quota.allowed) {
    throw new Error(`the hourly limit on model calls for scheduled jobs is used up. Try again in about ${Math.ceil(quota.resetInMs / 60_000)} minute(s).`);
  }
  const result = await callLLM({ messages }, apiKey, undefined, { sessionId: `heartbeat-${job.name}`, channel: "heartbeat" });

  // Half a decision is none: it must not be taken for a prompt to act on.
  if (result.truncated) {
    return { act: false, reason: "The model's triage reply was cut off, so nothing was done", prompt: null };
  }
  if (!result.text) {
    return { act: false, reason: "Triage returned no response", prompt: null };
  }

  try {
    // Strip markdown code fences if present
    const cleaned = result.text.replace(/^```(?:json)?\s*/m, "").replace(/\s*```$/m, "").trim();
    const parsed = JSON.parse(cleaned);
    return {
      act: !!parsed.act,
      reason: parsed.reason || "No reason given",
      prompt: parsed.prompt || null
    };
  } catch {
    // If the LLM didn't return valid JSON, treat the whole response as a prompt
    console.warn(`Heartbeat "${job.name}": triage returned non-JSON, treating as action prompt`);
    return {
      act: true,
      reason: "Triage returned free-text response",
      prompt: result.text
    };
  }
}

export interface HeartbeatController {
  /** Schedule a single job (starts its timer). */
  addJob(job: HeartbeatJob): void;
  /** Stop and remove a job's timer by name. */
  removeJob(name: string): void;
  /** Reload all jobs from SQLite — stops old timers, starts fresh. */
  reloadAll(): void;
  /** Manually trigger a job right now. Returns the agent result. */
  triggerJob(name: string): Promise<any>;
  /** Stop everything. */
  shutdown(): void;
}

export function startHeartbeat(
  jobs: HeartbeatJob[],
  skills: SkillMeta[],
  getApiKey: () => string,
  onResult?: (job: HeartbeatJob, result: any) => void
): HeartbeatController {
  /** For each scheduled job, the function that stops its timer. */
  const jobTimers = new Map<string, () => void>();
  const jobDefs = new Map<string, HeartbeatJob>();

  function scheduleJob(job: HeartbeatJob): void {
    // Remove existing timer if present
    jobTimers.get(job.name)?.();
    jobTimers.delete(job.name);

    let schedule: ParsedSchedule;
    try {
      schedule = parseCron(job.cron);
    } catch (err: any) {
      console.error(`Heartbeat job "${job.name}": ${err.message}`);
      return;
    }

    const mode = job.mode || "fixed";
    console.log(`Heartbeat: scheduling "${job.name}" (${mode}) every ${schedule.intervalMs / 1000}s`);

    jobDefs.set(job.name, job);
    jobTimers.set(job.name, repeatEvery(schedule.intervalMs, async () => {
      try {
        if (mode === "smart") {
          await executeSmartJob(job, skills, getApiKey, onResult);
        } else {
          await executeFixedJob(job, skills, getApiKey, onResult);
        }
      } catch (err: any) {
        console.error(`Heartbeat "${job.name}" failed: ${err.message}`);
      }
    }));
  }

  // Initial scheduling
  for (const job of jobs) scheduleJob(job);

  // Reminders and cron jobs set in chat are checked every 60s, whether or not
  // any heartbeat job is enabled.
  const cronTimer = setInterval(async () => {
    await loadSkillExport(skills, "cron_skill", "checkDueJobs");
    await loadSkillExport(skills, "reminder_skill", "takeDueReminders");
    await runScheduledChecks(skills, getApiKey, sources, onResult);
  }, 60_000);
  cronTimer.unref();

  const controller: HeartbeatController = {
    addJob(job: HeartbeatJob) {
      scheduleJob(job);
    },

    removeJob(name: string) {
      const stop = jobTimers.get(name);
      if (stop) {
        stop();
        jobTimers.delete(name);
        jobDefs.delete(name);
        console.log(`Heartbeat: removed "${name}"`);
      }
    },

    reloadAll() {
      // Stop all existing job timers
      for (const stop of jobTimers.values()) stop();
      jobTimers.clear();
      jobDefs.clear();

      // Re-read from SQLite and schedule
      const fresh = loadHeartbeatConfig();
      for (const job of fresh) scheduleJob(job);
      console.log(`Heartbeat: reloaded ${fresh.length} job(s) from database`);
    },

    async triggerJob(name: string) {
      // Check active scheduler first, then fall back to DB (for disabled jobs)
      let job = jobDefs.get(name);
      if (!job) {
        const dbJob = getJob(name);
        if (!dbJob) throw new Error(`Job "${name}" not found`);
        job = dbJob;
      }

      if ((job.mode || "fixed") === "smart") {
        return executeSmartJob(job, skills, getApiKey, onResult);
      } else {
        return executeFixedJob(job, skills, getApiKey, onResult);
      }
    },

    shutdown() {
      for (const stop of jobTimers.values()) stop();
      jobTimers.clear();
      jobDefs.clear();
      clearInterval(cronTimer);
    },
  };

  return controller;
}

async function executeFixedJob(
  job: HeartbeatJob,
  skills: SkillMeta[],
  getApiKey: () => string,
  onResult?: (job: HeartbeatJob, result: any) => void
) {
  const startMs = Date.now();
  const intervalMs = parseCron(job.cron).intervalMs;
  const msg: Message = {
    id: `hb-${randomUUID()}`,
    channel: "heartbeat",
    userId: "system",
    text: job.prompt,
    ts: Date.now()
  };

  let error: string | undefined;
  let result: any;
  try {
    result = await runAgentLoop(msg, skills, getApiKey(), {
      sessionId: `heartbeat-${job.name}`
    });
    onResult?.(job, result);
    recordRun(job.name, intervalMs, true);
  } catch (err: any) {
    error = err.message;
    recordRun(job.name, intervalMs, false, error);
    throw err;
  } finally {
    logTriage({
      ts: Date.now(),
      job: job.name,
      mode: "fixed",
      acted: true,
      reason: "fixed schedule",
      prompt: job.prompt,
      durationMs: Date.now() - startMs,
      result: result?.final?.slice(0, 5000) ?? null,
      error,
    });
  }
  console.log(`Heartbeat "${job.name}" completed: ${result.final ?? "(no output)"}`);
  return result;
}

async function executeSmartJob(
  job: HeartbeatJob,
  skills: SkillMeta[],
  getApiKey: () => string,
  onResult?: (job: HeartbeatJob, result: any) => void
) {
  const startMs = Date.now();
  const intervalMs = parseCron(job.cron).intervalMs;

  // Phase 1: Triage
  console.log(`Heartbeat "${job.name}": scanning context...`);
  let triage: TriageResult;
  try {
    triage = await triageSmartJob(job, getApiKey());
  } catch (err: any) {
    // Shown under Recent Runs and as a failure of the job, like a failed run.
    recordRun(job.name, intervalMs, false, err.message);
    logTriage({
      ts: Date.now(), job: job.name, mode: "smart", acted: false,
      reason: "the check could not be made", prompt: null, durationMs: Date.now() - startMs, error: err.message,
    });
    throw err;
  }
  console.log(`Heartbeat "${job.name}" triage: act=${triage.act}, reason="${triage.reason}"`);

  if (!triage.act || !triage.prompt) {
    logTriage({
      ts: Date.now(),
      job: job.name,
      mode: "smart",
      acted: false,
      reason: triage.reason,
      prompt: null,
      durationMs: Date.now() - startMs,
    });
    // No action is a successful triage outcome — clear stall state.
    recordRun(job.name, intervalMs, true);
    const skipped = { final: null, skipped: true, reason: triage.reason };
    onResult?.(job, skipped);
    return skipped;
  }

  // Safety gate: triage LLM is instructed but not trusted. Scan the generated
  // prompt against the shared SafetySpine pattern set before feeding it to the
  // agent loop. A hit is logged to the audit trail and skipped.
  const safety = checkSafe(triage.prompt);
  if (safety.blocked) {
    const reason = `triage prompt blocked by SafetySpine [${safety.label}]`;
    try {
      auditLogger.logBlock(
        safety.label ?? "triage",
        triage.prompt,
        "heartbeat",
        `heartbeat-${job.name}`,
        safety.patternIndex,
      );
    } catch {}
    logTriage({
      ts: Date.now(),
      job: job.name,
      mode: "smart",
      acted: false,
      reason,
      prompt: triage.prompt.slice(0, 500),
      durationMs: Date.now() - startMs,
    });
    const skipped = { final: null, skipped: true, reason };
    onResult?.(job, skipped);
    return skipped;
  }

  // Phase 2: Execute — prepend the original job prompt so the agent has full context,
  // followed by the triage-generated action prompt.
  const fullPrompt = `${job.prompt}\n\n---\nTriage decided to act. Reason: ${triage.reason}\nAction: ${triage.prompt}`;
  const msg: Message = {
    id: `hb-${randomUUID()}`,
    channel: "heartbeat",
    userId: "system",
    text: fullPrompt,
    ts: Date.now()
  };

  let error: string | undefined;
  let result: any;
  try {
    result = await runAgentLoop(msg, skills, getApiKey(), {
      sessionId: `heartbeat-${job.name}`
    });
    onResult?.(job, { ...result, triageReason: triage.reason });
    recordRun(job.name, intervalMs, true);
  } catch (err: any) {
    error = err.message;
    recordRun(job.name, intervalMs, false, error);
    throw err;
  } finally {
    logTriage({
      ts: Date.now(),
      job: job.name,
      mode: "smart",
      acted: true,
      reason: triage.reason,
      prompt: triage.prompt.slice(0, 5000),
      durationMs: Date.now() - startMs,
      result: result?.final?.slice(0, 5000) ?? null,
      error,
    });
  }
  console.log(`Heartbeat "${job.name}" acted: ${result.final ?? "(no output)"}`);
  return result;
}
