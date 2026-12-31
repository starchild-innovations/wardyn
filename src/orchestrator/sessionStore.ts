import { getDb } from "../db.js";
import { callLLM } from "../llm/router.js";
import { encryptPayload, decryptPayload } from "../security/sessionEncryption.js";
import { replayableTurns } from "./replyGuard.js";

const MAX_MESSAGES = 40;
/** At most this many messages go into one summary, so a long backlog cannot make a huge request. */
const MAX_SUMMARIZED = 100;
/** After a summary that failed, the next one is not tried before this. */
const SUMMARY_RETRY_MS = 60_000;
const MAX_SESSIONS = 200;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

export interface SessionMessage {
  role: "user" | "assistant" | "tool" | "system";
  content: string | null;
  tool_calls?: any[];
  tool_call_id?: string;
  ts: number;
}

export type ThinkingLevel = "off" | "minimal" | "low" | "medium" | "high" | "xhigh";
export const THINKING_LEVELS: ThinkingLevel[] = ["off", "minimal", "low", "medium", "high", "xhigh"];

export interface Session {
  id: string;
  userId: string;
  summary: string;
  messages: SessionMessage[];
  createdAt: number;
  updatedAt: number;
  strategistMode: boolean;
  thinkingLevel: ThinkingLevel;
  /** The stored chat cannot be read (KEY_PASSPHRASE changed, or the row is damaged). */
  unreadable?: boolean;
}

/** Marks the id of a chat that was set aside because it could not be read. */
const SET_ASIDE = "~locked-";

/** What the user is told when their earlier messages cannot be read. */
export const UNREADABLE_CHAT_NOTICE =
  "[The earlier messages in this chat cannot be read. They were stored under a different KEY_PASSPHRASE, or are damaged. " +
  "Nothing was overwritten: they are kept apart, and this chat starts again from here. To get them back, set the old " +
  "KEY_PASSPHRASE again and restart, within 7 days of their last message.]";

/** The stored text of a chat, or null when it cannot be read. */
function readStored(row: any): { messages: SessionMessage[]; summary: string } | null {
  try {
    const messages = JSON.parse(decryptPayload(row.messages));
    if (!Array.isArray(messages)) return null;
    return { messages, summary: row.summary ? decryptPayload(row.summary) : "" };
  } catch {
    return null;
  }
}

/** Keep a chat that cannot be read under an id of its own, so nothing is written over it. */
function setAside(sessionId: string): void {
  const db = getDb();
  const taken = db.prepare("SELECT 1 FROM sessions WHERE id = ?");
  const base = `${sessionId}${SET_ASIDE}${Date.now()}`;
  let id = base;
  for (let n = 2; taken.get(id); n++) id = `${base}-${n}`;
  db.prepare("UPDATE sessions SET id = ? WHERE id = ?").run(id, sessionId);
}

/** The newest chat set aside for this id that can be read again, now that its passphrase is back. */
function findReadableAside(sessionId: string): any {
  const prefix = sessionId + SET_ASIDE;
  const rows = getDb()
    .prepare("SELECT * FROM sessions WHERE substr(id, 1, ?) = ? ORDER BY updated_at DESC")
    .all(prefix.length, prefix) as any[];
  return rows.find(r => readStored(r) !== null) ?? null;
}

export function loadSession(sessionId: string): Session | null {
  const db = getDb();
  let row = db.prepare("SELECT * FROM sessions WHERE id = ?").get(sessionId) as any;
  let stored = row ? readStored(row) : null;
  if (!stored) {
    // The old passphrase is back: the chat set aside under it takes its place
    // again, and the one that cannot be read now is set aside instead.
    const back = findReadableAside(sessionId);
    if (back) {
      db.transaction(() => {
        if (row) setAside(sessionId);
        db.prepare("UPDATE sessions SET id = ? WHERE id = ?").run(sessionId, back.id);
      })();
      row = { ...back, id: sessionId };
      stored = readStored(row);
    }
  }
  if (!row) return null;
  return {
    id: row.id,
    userId: row.user_id,
    summary: stored?.summary ?? "",
    messages: stored?.messages ?? [],
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    strategistMode: !!row.strategist_mode,
    thinkingLevel: (row.thinking_level as ThinkingLevel) || "medium",
    ...(stored ? {} : { unreadable: true }),
  };
}

export function saveSession(session: Session): void {
  session.updatedAt = Date.now();
  const db = getDb();
  // Never write over a chat that cannot be read: its passphrase may come back.
  const current = db.prepare("SELECT messages, summary FROM sessions WHERE id = ?").get(session.id) as any;
  if (current && !readStored(current)) setAside(session.id);
  delete session.unreadable;
  db.prepare(`
    INSERT INTO sessions (id, user_id, summary, messages, created_at, updated_at, strategist_mode, thinking_level)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      user_id         = excluded.user_id,
      summary         = excluded.summary,
      messages        = excluded.messages,
      updated_at      = excluded.updated_at,
      strategist_mode = excluded.strategist_mode,
      thinking_level  = excluded.thinking_level
  `).run(
    session.id,
    session.userId,
    session.summary ? encryptPayload(session.summary) : "",
    encryptPayload(JSON.stringify(session.messages)),
    session.createdAt,
    session.updatedAt,
    session.strategistMode ? 1 : 0,
    session.thinkingLevel,
  );
}

export function createSession(sessionId: string, userId: string): Session {
  return {
    id: sessionId,
    userId,
    summary: "",
    messages: [],
    createdAt: Date.now(),
    updatedAt: Date.now(),
    strategistMode: false,
    thinkingLevel: (process.env.DEFAULT_THINKING_LEVEL as ThinkingLevel) || "medium",
  };
}

export function setThinkingLevel(sessionId: string, level: ThinkingLevel): Session | null {
  const s = loadSession(sessionId);
  if (!s) return null;
  s.thinkingLevel = level;
  // Only the setting changes: a chat that cannot be read stays where it is.
  if (s.unreadable) getDb().prepare("UPDATE sessions SET thinking_level = ? WHERE id = ?").run(level, sessionId);
  else saveSession(s);
  return s;
}

export function getOrCreateSession(sessionId: string, userId: string): Session {
  return loadSession(sessionId) ?? createSession(sessionId, userId);
}

export function appendToSession(session: Session, ...msgs: SessionMessage[]): void {
  session.messages.push(...msgs);
}

const summaryFailedAt = new Map<string, number>();

/**
 * Replace the older half of a long chat with a summary. The messages are
 * removed only once there is a summary of them: when the model cannot be
 * reached, declines, or sends an empty or cut-off reply, they all stay, and it
 * is tried again on a later message.
 */
export async function compactIfNeeded(session: Session, apiKey: string): Promise<void> {
  if (session.messages.length <= MAX_MESSAGES) return;
  if (Date.now() - (summaryFailedAt.get(session.id) ?? -Infinity) < SUMMARY_RETRY_MS) return;

  let cutoff = Math.min(Math.floor(session.messages.length / 2), MAX_SUMMARIZED);
  // What is kept starts with a user message, not halfway through an exchange.
  const nextUser = session.messages.findIndex((m, i) => i >= cutoff && m.role === "user");
  if (nextUser > 0) cutoff = nextUser;
  const oldMessages = session.messages.slice(0, cutoff);

  const transcript = oldMessages
    .filter(m => m.content)
    .map(m => `${m.role}: ${(m.content ?? "").slice(0, 300)}`)
    .join("\n");

  try {
    const result = await callLLM({
      messages: [
        { role: "system", content: "Summarize this conversation history into a concise paragraph. Preserve key facts, decisions, and context the user would need to continue the conversation. Do not exceed 200 words." },
        { role: "user", content: (session.summary ? `Previous summary:\n${session.summary}\n\nNew messages:\n` : "") + transcript }
      ]
    }, apiKey);

    const summary = result.text?.trim();
    if (!summary || result.truncated || result.declined) throw new Error("the model wrote no complete summary");
    session.summary = summary;
    session.messages = session.messages.slice(cutoff);
    summaryFailedAt.delete(session.id);
  } catch (err: any) {
    if (summaryFailedAt.size >= MAX_SESSIONS) summaryFailedAt.clear();
    summaryFailedAt.set(session.id, Date.now());
    console.warn(`[session] a long chat could not be summarized, so all its messages are kept: ${String(err?.message ?? err).split("\n")[0]}`);
  }
}

/**
 * The turns of a chat to send to the model. A chat that could not be
 * summarized keeps growing in storage; the model gets its newest messages
 * only, and `omitted` says how many it does not see.
 */
export function turnsForModel(messages: SessionMessage[]): { turns: SessionMessage[]; omitted: number } {
  const all = replayableTurns(messages);
  if (all.length <= MAX_MESSAGES) return { turns: all, omitted: 0 };
  let turns = all.slice(-MAX_MESSAGES);
  const firstUser = turns.findIndex(m => m.role === "user");
  if (firstUser > 0) turns = turns.slice(firstUser);
  return { turns, omitted: all.length - turns.length };
}

export interface SessionSearchHit {
  id: string;
  userId: string;
  updatedAt: number;
  matchIn: "summary" | "message";
  snippet: string;
}

/**
 * Search sessions by free-text query. Matches against summary and message content.
 * Uses SQL LIKE — fine for the single-operator scale (low thousands of sessions).
 */
export function searchSessions(query: string, limit = 50, userId?: string): SessionSearchHit[] {
  const q = query.trim();
  if (!q) return [];
  const db = getDb();
  const qLower = q.toLowerCase();

  // Encrypted payloads can't be LIKE-searched at the SQL level — scan recent
  // sessions in app code. Cap the scan window so a large session table
  // doesn't turn every search into a full-table O(n) decrypt.
  const SCAN_CAP = 500;
  const rows = userId
    ? db.prepare(
        "SELECT id, user_id, summary, messages, updated_at FROM sessions " +
        "WHERE user_id = ? ORDER BY updated_at DESC LIMIT ?"
      ).all(userId, SCAN_CAP) as any[]
    : db.prepare(
        "SELECT id, user_id, summary, messages, updated_at FROM sessions " +
        "ORDER BY updated_at DESC LIMIT ?"
      ).all(SCAN_CAP) as any[];

  const hits: SessionSearchHit[] = [];
  for (const r of rows) {
    if (hits.length >= limit) break;

    let summary = "";
    let msgs: SessionMessage[] = [];
    try { summary = r.summary ? decryptPayload(r.summary) : ""; } catch {}
    try { msgs = JSON.parse(decryptPayload(r.messages)); } catch {}

    let matchIn: "summary" | "message" | null = null;
    let snippet = "";
    if (summary && summary.toLowerCase().includes(qLower)) {
      matchIn = "summary";
      snippet = buildSnippet(summary, qLower);
    } else {
      const hit = msgs.find(m => typeof m.content === "string" && m.content.toLowerCase().includes(qLower));
      if (hit && typeof hit.content === "string") {
        matchIn = "message";
        snippet = buildSnippet(hit.content, qLower);
      }
    }

    if (!matchIn) continue;
    hits.push({
      id: r.id,
      userId: r.user_id,
      updatedAt: r.updated_at,
      matchIn,
      snippet,
    });
  }
  return hits;
}

function buildSnippet(text: string, qLower: string, radius = 60): string {
  const idx = text.toLowerCase().indexOf(qLower);
  if (idx < 0) return text.slice(0, radius * 2);
  const start = Math.max(0, idx - radius);
  const end = Math.min(text.length, idx + qLower.length + radius);
  const prefix = start > 0 ? "…" : "";
  const suffix = end < text.length ? "…" : "";
  return prefix + text.slice(start, end).replace(/\s+/g, " ").trim() + suffix;
}

export function listSessions(userId?: string): string[] {
  const db = getDb();
  if (!userId) {
    const rows = db.prepare("SELECT id FROM sessions ORDER BY updated_at DESC").all() as any[];
    return rows.map(r => r.id);
  }
  const rows = db.prepare("SELECT id FROM sessions WHERE user_id = ? ORDER BY updated_at DESC").all(userId) as any[];
  return rows.map(r => r.id);
}

export function cleanExpiredSessions(): void {
  const db = getDb();
  const cutoff = Date.now() - SESSION_TTL_MS;

  // Remove expired
  db.prepare("DELETE FROM sessions WHERE updated_at < ?").run(cutoff);

  // Evict oldest if over max
  const count = (db.prepare("SELECT COUNT(*) as cnt FROM sessions").get() as any).cnt;
  if (count > MAX_SESSIONS) {
    db.prepare(`
      DELETE FROM sessions WHERE id IN (
        SELECT id FROM sessions ORDER BY updated_at ASC LIMIT ?
      )
    `).run(count - MAX_SESSIONS);
  }
}
