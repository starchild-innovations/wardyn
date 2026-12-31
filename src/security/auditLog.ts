import { randomUUID, createHash } from "crypto";
import { getDb } from "../db.js";
import { BLOCKED_PATTERNS } from "./safetySpine.js";

const SENSITIVE_KEY = /(key|token|secret|password|passphrase|credential)/i;

export interface AuditEvent {
  id: string;
  ts: number;
  type: "block" | "tool_exec";
  channel: string;
  sessionId: string;
  blockedCommand?: string;
  patternLabel?: string;
  patternIndex?: number;
  toolName?: string;
  toolArgs?: Record<string, unknown>;
  durationMs?: number;
  success?: boolean;
  error?: string;
  prevHash?: string;
  hash?: string;
}

export type ThreatLevel = "low" | "medium" | "high" | "critical";

export interface AuditStats {
  totalBlocks: number;
  totalToolExecs: number;
  toolExecSuccessRate: number;
  blocksByCategory: Record<string, number>;
  toolExecsByName: Record<string, { total: number; failures: number; avgDurationMs: number }>;
  threatLevel: ThreatLevel;
  lastBlockTs: number | null;
}

export interface PatternInfo {
  index: number;
  label: string;
  regex: string;
  hitCount: number;
}

function sanitizeValue(key: string | null, value: unknown, seen: WeakSet<object>, depth: number): unknown {
  if (depth > 8) return "[depth-limit]";
  if (key !== null && SENSITIVE_KEY.test(key)) return "***";
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return value.length > 100 ? value.slice(0, 100) + "..." : value;
  if (typeof value !== "object") return value;
  if (seen.has(value as object)) return "[cycle]";
  seen.add(value as object);
  if (Array.isArray(value)) {
    return value.map(v => sanitizeValue(null, v, seen, depth + 1));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out[k] = sanitizeValue(k, v, seen, depth + 1);
  }
  return out;
}

function sanitizeArgs(args: Record<string, unknown>): Record<string, unknown> {
  const seen = new WeakSet<object>();
  return sanitizeValue(null, args, seen, 0) as Record<string, unknown>;
}

const GENESIS = "GENESIS";

/** Where the chain is expected to start. */
interface ChainAnchor {
  hash: string;
  known: boolean;
  broken: number;
  prunedAt: number | null;
}

export interface ChainStatus {
  /** True only for "intact". */
  valid: boolean;
  /**
   * intact: every event links back to the start, or to the last event that was pruned.
   * start-unknown: the events that are left are consistent, but older ones were
   *   removed (by the clean-up of v0.1.16 or earlier, or by someone; there is no record of which).
   * tampered: an event was changed, or removed other than by the clean-up.
   */
  state: "intact" | "start-unknown" | "tampered";
  totalChecked: number;
  brokenLinks: number[];
  /** Broken links found earlier in events that have since been pruned. */
  brokenPruned: number;
  /** When the clean-up last removed old events. */
  prunedAt: number | null;
}

function hashEvent(event: AuditEvent): string {
  const { hash: _h, ...rest } = event;
  return createHash("sha256").update(JSON.stringify(rest)).digest("hex");
}

/**
 * Events are read in the order they were written (rowid), never by their time:
 * the computer's clock can be set back. A log that v0.1.18 or earlier rebuilt
 * is linked in order of time instead, so when the written order does not check
 * out, the order the links themselves give is tried. Only an unbroken chain
 * through every event counts, so this cannot hide a change.
 */
const IN_ORDER = "ORDER BY rowid ASC";

function checkChain(rows: any[], start: string): { rows: any[]; brokenLinks: number[]; lastHash: string } {
  const written = checkRows(rows, start);
  if (written.brokenLinks.length > 0) {
    const linked = followLinks(rows, start);
    if (linked) {
      const check = checkRows(linked, start);
      if (check.brokenLinks.length === 0) return { rows: linked, ...check };
    }
  }
  return { rows, ...written };
}

/** The rows in the order their links give, or null unless that is one line through all of them. */
function followLinks(rows: any[], start: string): any[] | null {
  const next = new Map<string, any>();
  for (const r of rows) {
    if (!r.hash || !r.prev_hash || next.has(r.prev_hash)) return null;
    next.set(r.prev_hash, r);
  }
  const out: any[] = [];
  for (let r = next.get(start); r && out.length < rows.length; r = next.get(r.hash)) out.push(r);
  return out.length === rows.length ? out : null;
}

/** Check that each row is unchanged and links to the one before it, starting from `prevHash`. */
function checkRows(rows: any[], prevHash: string): { brokenLinks: number[]; lastHash: string } {
  const brokenLinks: number[] = [];

  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    if (!r.hash) continue;

    const evt: AuditEvent = {
      id: r.id, ts: r.ts, type: r.type, channel: r.channel, sessionId: r.session_id,
      blockedCommand: r.blocked_command ?? undefined, patternLabel: r.pattern_label ?? undefined,
      patternIndex: r.pattern_index ?? undefined, toolName: r.tool_name ?? undefined,
      toolArgs: r.tool_args ? JSON.parse(r.tool_args) : undefined,
      durationMs: r.duration_ms ?? undefined,
      success: r.success != null ? !!r.success : undefined,
      error: r.error ?? undefined, prevHash: r.prev_hash ?? undefined, hash: r.hash ?? undefined,
    };

    if (evt.prevHash && evt.prevHash !== prevHash) brokenLinks.push(i);
    const computed = hashEvent(evt);
    if (computed !== evt.hash) brokenLinks.push(i);
    prevHash = evt.hash!;
  }

  return { brokenLinks, lastHash: prevHash };
}

class AuditLogger {
  private lastHash: string = GENESIS;
  /** The rebuild count `lastHash` belongs to. */
  private epoch = 0;

  constructor() {
    this.loadLastHash();
  }

  private loadLastHash(): void {
    try {
      const anchor = this.anchor();
      // The newest event no other one links to: the end of the chain, whatever the clock said.
      const row = getDb().prepare(`
        SELECT hash FROM audit_events WHERE hash IS NOT NULL
          AND hash NOT IN (SELECT prev_hash FROM audit_events WHERE prev_hash IS NOT NULL)
        ORDER BY rowid DESC LIMIT 1`).get() as any;
      this.lastHash = row?.hash ?? anchor.hash;
      this.epoch = this.storedEpoch();
    } catch {}
  }

  private storedEpoch(): number {
    const row = getDb().prepare("SELECT epoch FROM audit_anchor WHERE id = 1").get() as any;
    return row?.epoch ?? 0;
  }

  /**
   * Where the chain starts. It is recorded the first time this runs, so that
   * oldest events removed by hand after that are noticed. A log that no longer
   * starts at GENESIS by then has already lost events, and nothing says how.
   */
  private anchor(): ChainAnchor {
    const db = getDb();
    const row = db.prepare("SELECT hash, known, broken, pruned_at FROM audit_anchor WHERE id = 1").get() as any;
    if (row) return { hash: row.hash, known: !!row.known, broken: row.broken, prunedAt: row.pruned_at };
    const first = db
      .prepare(`SELECT prev_hash FROM audit_events WHERE hash IS NOT NULL ORDER BY (prev_hash = '${GENESIS}') DESC, rowid ASC LIMIT 1`)
      .get() as any;
    const hash = first?.prev_hash ?? GENESIS;
    return this.setAnchor({ hash, known: hash === GENESIS, broken: 0, prunedAt: null });
  }

  private setAnchor(a: ChainAnchor): ChainAnchor {
    getDb()
      .prepare(`INSERT INTO audit_anchor (id, hash, known, broken, pruned_at) VALUES (1, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET hash = excluded.hash, known = excluded.known, broken = excluded.broken, pruned_at = excluded.pruned_at`)
      .run(a.hash, a.known ? 1 : 0, a.broken, a.prunedAt);
    return a;
  }

  /** The chain starts over from what is stored now; a server that is running takes note at its next event. */
  private startNewEpoch(): void {
    getDb().prepare("UPDATE audit_anchor SET epoch = epoch + 1 WHERE id = 1").run();
    this.epoch = this.storedEpoch();
  }

  private insert(event: AuditEvent): void {
    // Immediate: nothing else can rebuild the chain between reading its end and adding to it.
    getDb().transaction(() => {
      // `npm run doctor -- --reseed-audit` rebuilt it while this server was running.
      if (this.storedEpoch() !== this.epoch) this.loadLastHash();
      this.append(event);
    }).immediate();
  }

  private append(event: AuditEvent): void {
    event.prevHash = this.lastHash;
    event.hash = hashEvent(event);

    const db = getDb();
    db.prepare(`
      INSERT INTO audit_events
        (id, ts, type, channel, session_id, blocked_command, pattern_label, pattern_index,
         tool_name, tool_args, duration_ms, success, error, prev_hash, hash)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      event.id, event.ts, event.type, event.channel, event.sessionId,
      event.blockedCommand ?? null, event.patternLabel ?? null, event.patternIndex ?? null,
      event.toolName ?? null, event.toolArgs ? JSON.stringify(event.toolArgs) : null,
      event.durationMs ?? null, event.success != null ? (event.success ? 1 : 0) : null,
      event.error ?? null, event.prevHash ?? null, event.hash ?? null,
    );
    this.lastHash = event.hash;
  }

  logBlock(label: string, command: string, channel: string, sessionId: string, patternIndex?: number): void {
    const event: AuditEvent = {
      id: randomUUID(),
      ts: Date.now(),
      type: "block",
      channel,
      sessionId,
      blockedCommand: command.length > 200 ? command.slice(0, 200) + "..." : command,
      patternLabel: label,
      patternIndex,
    };
    this.insert(event);
  }

  logToolExec(
    toolName: string, args: Record<string, unknown>,
    channel: string, sessionId: string,
    durationMs: number, success: boolean, error?: string
  ): void {
    const event: AuditEvent = {
      id: randomUUID(),
      ts: Date.now(),
      type: "tool_exec",
      channel,
      sessionId,
      toolName,
      toolArgs: sanitizeArgs(args),
      durationMs,
      success,
      error: error ? (error.length > 500 ? error.slice(0, 500) + "..." : error) : undefined,
    };
    this.insert(event);
  }

  getRecentEvents(limit = 50, offset = 0, type?: "block" | "tool_exec"): { events: AuditEvent[]; total: number } {
    const db = getDb();
    let countSql = "SELECT COUNT(*) as cnt FROM audit_events";
    let selectSql = "SELECT * FROM audit_events";
    const params: any[] = [];

    if (type) {
      countSql += " WHERE type = ?";
      selectSql += " WHERE type = ?";
      params.push(type);
    }

    const total = (db.prepare(countSql).get(...params) as any).cnt;

    selectSql += " ORDER BY ts DESC, rowid DESC LIMIT ? OFFSET ?";
    const rows = db.prepare(selectSql).all(...params, limit, offset) as any[];

    const events: AuditEvent[] = rows.map(r => ({
      id: r.id,
      ts: r.ts,
      type: r.type,
      channel: r.channel,
      sessionId: r.session_id,
      blockedCommand: r.blocked_command ?? undefined,
      patternLabel: r.pattern_label ?? undefined,
      patternIndex: r.pattern_index ?? undefined,
      toolName: r.tool_name ?? undefined,
      toolArgs: r.tool_args ? JSON.parse(r.tool_args) : undefined,
      durationMs: r.duration_ms ?? undefined,
      success: r.success != null ? !!r.success : undefined,
      error: r.error ?? undefined,
      prevHash: r.prev_hash ?? undefined,
      hash: r.hash ?? undefined,
    }));

    return { events, total };
  }

  getStats(): AuditStats {
    const db = getDb();
    const oneHourAgo = Date.now() - 3_600_000;

    // Block stats
    const blockTotal = (db.prepare("SELECT COUNT(*) as cnt FROM audit_events WHERE type = 'block'").get() as any).cnt;
    const blocksLastHour = (db.prepare("SELECT COUNT(*) as cnt FROM audit_events WHERE type = 'block' AND ts > ?").get(oneHourAgo) as any).cnt;
    const lastBlock = db.prepare("SELECT ts FROM audit_events WHERE type = 'block' ORDER BY ts DESC LIMIT 1").get() as any;

    // Blocks by category
    const blockCats = db.prepare(
      "SELECT pattern_label, COUNT(*) as cnt FROM audit_events WHERE type = 'block' AND pattern_label IS NOT NULL GROUP BY pattern_label"
    ).all() as any[];
    const blocksByCategory: Record<string, number> = {};
    for (const r of blockCats) blocksByCategory[r.pattern_label] = r.cnt;

    // Tool exec stats
    const toolTotal = (db.prepare("SELECT COUNT(*) as cnt FROM audit_events WHERE type = 'tool_exec'").get() as any).cnt;
    const toolSuccesses = (db.prepare("SELECT COUNT(*) as cnt FROM audit_events WHERE type = 'tool_exec' AND success = 1").get() as any).cnt;

    const toolRows = db.prepare(
      "SELECT tool_name, COUNT(*) as total, SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) as failures, AVG(duration_ms) as avg_dur FROM audit_events WHERE type = 'tool_exec' AND tool_name IS NOT NULL GROUP BY tool_name"
    ).all() as any[];
    const toolExecsByName: Record<string, { total: number; failures: number; avgDurationMs: number }> = {};
    for (const r of toolRows) {
      toolExecsByName[r.tool_name] = { total: r.total, failures: r.failures, avgDurationMs: Math.round(r.avg_dur ?? 0) };
    }

    let threatLevel: ThreatLevel = "low";
    if (blocksLastHour >= 10) threatLevel = "critical";
    else if (blocksLastHour >= 3) threatLevel = "high";
    else if (blocksLastHour >= 1) threatLevel = "medium";

    return {
      totalBlocks: blockTotal,
      totalToolExecs: toolTotal,
      toolExecSuccessRate: toolTotal > 0 ? toolSuccesses / toolTotal : 1,
      blocksByCategory,
      toolExecsByName,
      threatLevel,
      lastBlockTs: lastBlock?.ts ?? null,
    };
  }

  getPatternHitCounts(): PatternInfo[] {
    const db = getDb();
    const rows = db.prepare(
      "SELECT pattern_index, COUNT(*) as cnt FROM audit_events WHERE type = 'block' AND pattern_index IS NOT NULL GROUP BY pattern_index"
    ).all() as any[];
    const hitMap = new Map<number, number>();
    for (const r of rows) hitMap.set(r.pattern_index, r.cnt);

    return BLOCKED_PATTERNS.map((p, i) => ({
      index: i,
      label: p.label,
      regex: p.regex.source,
      hitCount: hitMap.get(i) ?? 0,
    }));
  }

  verifyChain(): ChainStatus {
    const anchor = this.anchor();
    const rows = getDb().prepare(`SELECT * FROM audit_events ${IN_ORDER}`).all() as any[];
    const { brokenLinks } = checkChain(rows, anchor.hash);
    const state = brokenLinks.length > 0 || anchor.broken > 0 ? "tampered" : anchor.known ? "intact" : "start-unknown";
    return {
      valid: state === "intact", state, totalChecked: rows.length, brokenLinks,
      brokenPruned: anchor.broken, prunedAt: anchor.prunedAt,
    };
  }

  exportLog(): string {
    const db = getDb();
    // In the order of the chain, so an exported copy can be checked too.
    const { rows } = checkChain(db.prepare(`SELECT * FROM audit_events ${IN_ORDER}`).all() as any[], this.anchor().hash);
    return rows.map(r => {
      const evt: AuditEvent = {
        id: r.id, ts: r.ts, type: r.type, channel: r.channel, sessionId: r.session_id,
        blockedCommand: r.blocked_command ?? undefined, patternLabel: r.pattern_label ?? undefined,
        patternIndex: r.pattern_index ?? undefined, toolName: r.tool_name ?? undefined,
        toolArgs: r.tool_args ? JSON.parse(r.tool_args) : undefined,
        durationMs: r.duration_ms ?? undefined,
        success: r.success != null ? !!r.success : undefined,
        error: r.error ?? undefined, prevHash: r.prev_hash ?? undefined, hash: r.hash ?? undefined,
      };
      return JSON.stringify(evt);
    }).join("\n") + "\n";
  }

  /**
   * Aggregate tool executions over the last `hours` window.
   * Returns per-tool summary + hourly buckets for a simple activity chart.
   */
  getToolHistory(hours = 24): {
    windowHours: number;
    perTool: Array<{ tool: string; total: number; failures: number; successRate: number; avgDurationMs: number; lastTs: number }>;
    hourly: Array<{ hourStart: number; total: number; failures: number }>;
    totals: { total: number; failures: number; successRate: number };
  } {
    const db = getDb();
    const since = Date.now() - hours * 3600_000;

    const perToolRows = db.prepare(
      `SELECT tool_name,
              COUNT(*) as total,
              SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) as failures,
              AVG(duration_ms) as avg_dur,
              MAX(ts) as last_ts
       FROM audit_events
       WHERE type = 'tool_exec' AND tool_name IS NOT NULL AND ts >= ?
       GROUP BY tool_name
       ORDER BY total DESC`
    ).all(since) as any[];

    const perTool = perToolRows.map(r => ({
      tool: r.tool_name,
      total: r.total,
      failures: r.failures,
      successRate: r.total > 0 ? (r.total - r.failures) / r.total : 1,
      avgDurationMs: Math.round(r.avg_dur ?? 0),
      lastTs: r.last_ts,
    }));

    // Bucket by hour
    const hourMs = 3600_000;
    const bucketStart = Math.floor(since / hourMs) * hourMs;
    const buckets = new Map<number, { total: number; failures: number }>();
    for (let t = bucketStart; t <= Date.now(); t += hourMs) {
      buckets.set(t, { total: 0, failures: 0 });
    }
    const hourlyRows = db.prepare(
      `SELECT ts, success FROM audit_events WHERE type = 'tool_exec' AND ts >= ?`
    ).all(since) as any[];
    for (const r of hourlyRows) {
      const h = Math.floor(r.ts / hourMs) * hourMs;
      const b = buckets.get(h);
      if (b) {
        b.total++;
        if (r.success === 0) b.failures++;
      }
    }
    const hourly = Array.from(buckets.entries())
      .sort(([a], [b]) => a - b)
      .map(([hourStart, v]) => ({ hourStart, ...v }));

    const total = perTool.reduce((s, t) => s + t.total, 0);
    const failures = perTool.reduce((s, t) => s + t.failures, 0);

    return {
      windowHours: hours,
      perTool,
      hourly,
      totals: { total, failures, successRate: total > 0 ? (total - failures) / total : 1 },
    };
  }

  clearLog(): void {
    const db = getDb();
    db.transaction(() => {
      db.prepare("DELETE FROM audit_events").run();
      this.setAnchor({ hash: GENESIS, known: true, broken: 0, prunedAt: null });
      this.startNewEpoch();
    }).immediate();
    this.lastHash = GENESIS;
  }

  /**
   * Recompute prev_hash + hash for every event in the order they were written,
   * restarting from GENESIS. Use after a chain break is detected (e.g. from
   * a botched migration or pre-chain rows imported in a backfill). This
   * destroys the historical attestation for prior events but restores a
   * valid chain so future inserts continue to be tamper-evident.
   *
   * Returns { fixed, total } so callers can report the impact.
   */
  reseedChain(): { fixed: number; total: number } {
    const db = getDb();
    const update = db.prepare("UPDATE audit_events SET prev_hash = ?, hash = ? WHERE id = ?");
    const { prunedAt } = this.anchor();
    let prev = GENESIS;
    let fixed = 0;
    let total = 0;
    const txn = db.transaction(() => {
      const rows = db.prepare(`SELECT * FROM audit_events ${IN_ORDER}`).all() as any[];
      total = rows.length;
      for (const r of rows) {
        const evt: AuditEvent = {
          id: r.id, ts: r.ts, type: r.type, channel: r.channel, sessionId: r.session_id,
          blockedCommand: r.blocked_command ?? undefined, patternLabel: r.pattern_label ?? undefined,
          patternIndex: r.pattern_index ?? undefined, toolName: r.tool_name ?? undefined,
          toolArgs: r.tool_args ? JSON.parse(r.tool_args) : undefined,
          durationMs: r.duration_ms ?? undefined,
          success: r.success != null ? !!r.success : undefined,
          error: r.error ?? undefined,
          prevHash: prev,
        };
        const newHash = hashEvent(evt);
        if (r.prev_hash !== prev || r.hash !== newHash) {
          update.run(prev, newHash, r.id);
          fixed++;
        }
        prev = newHash;
      }
      this.setAnchor({ hash: GENESIS, known: true, broken: 0, prunedAt });
      this.startNewEpoch();
    });
    txn.immediate();
    this.lastHash = prev;
    return { fixed, total };
  }

  /**
   * Delete audit events older than `retentionDays`. The hash of the last one
   * deleted is stored as the place the chain now starts from, so what is left
   * still verifies. The events are checked before they go: a broken link among
   * them is counted, so a clean-up cannot hide that the log was changed.
   *
   * Only the beginning of the chain is removed, up to the first event that is
   * still within retention. An event with an old date after that one (the clock
   * was wrong for a while) stays until its neighbours go.
   *
   * Returns the number of rows deleted.
   */
  pruneOlderThan(retentionDays: number): number {
    if (!Number.isFinite(retentionDays) || retentionDays <= 0) return 0;
    const db = getDb();
    const now = Date.now();
    const cutoff = now - retentionDays * 24 * 3_600_000;
    return db.transaction(() => {
      const newestOld = (db.prepare("SELECT MAX(rowid) AS id FROM audit_events WHERE ts < ?").get(cutoff) as any).id;
      if (newestOld === null) return 0;
      const anchor = this.anchor();
      let found = checkChain(db.prepare(`SELECT rowid AS rid, * FROM audit_events WHERE rowid <= ? ${IN_ORDER}`).all(newestOld) as any[], anchor.hash);
      // Linked in another order than it was written in: that takes every event to see.
      if (found.brokenLinks.length > 0) {
        const all = checkChain(db.prepare(`SELECT rowid AS rid, * FROM audit_events ${IN_ORDER}`).all() as any[], anchor.hash);
        if (all.brokenLinks.length === 0) found = all;
      }
      let count = 0;
      for (let i = 0; i < found.rows.length; i++) {
        const { ts } = found.rows[i];
        if (ts < cutoff) count = i + 1;
        else if (ts <= now) break;
        // A date in the future says nothing about its age: the events around it decide.
      }
      if (count === 0) return 0;
      const old = found.rows.slice(0, count);
      const { brokenLinks, lastHash } = checkRows(old, anchor.hash);
      const remove = db.prepare("DELETE FROM audit_events WHERE rowid = ?");
      for (const r of old) remove.run(r.rid);
      // Events missing before the first one kept would be past retention by now too.
      this.setAnchor({ hash: lastHash, known: true, broken: anchor.broken + brokenLinks.length, prunedAt: now });
      return count;
    }).immediate();
  }
}

export const auditLogger = new AuditLogger();
