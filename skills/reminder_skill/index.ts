import { promises as fs } from "fs";
import path from "path";
import crypto from "crypto";

export const parameters = {
  type: "object",
  properties: {
    action: {
      type: "string",
      enum: ["set", "list", "delete", "check"],
      description: "Reminder action: set (create), list (show all), delete (remove by id), check (return due reminders)",
    },
    message: { type: "string", description: "Reminder message (required for set)" },
    dueIn: { type: "string", description: "How long from now, in seconds, minutes, hours, days or weeks — e.g. '30m', '1.5h', '1d', '2w', '3h30m' (required for set). For months, give the number of days." },
    id: { type: "string", description: "Reminder ID (required for delete)" },
  },
  required: ["action"],
};

/* ────────────────────── types ────────────────────── */

interface Reminder {
  id: string;
  message: string;
  createdAt: string;
  dueAt: string;
  fired: boolean;
}

/** Told to the user when a reminder is set: it does not arrive as a chat message. */
export const WHERE_IT_APPEARS =
  "When it is due, the reminder is listed under Recent Runs on Wardyn's Heartbeat page (/ui/heartbeat.html) and printed in the server's log. It is not sent to this chat. Wardyn must be running; it checks once a minute.";

interface ReminderStore {
  reminders: Reminder[];
}

/* ────────────────────── file path ────────────────────── */

const STORE_PATH = path.join(process.cwd(), "config", "reminders.json");

async function loadStore(): Promise<ReminderStore> {
  try {
    const raw = await fs.readFile(STORE_PATH, "utf8");
    return JSON.parse(raw);
  } catch {
    return { reminders: [] };
  }
}

// The minute-by-minute check and a chat can touch the file at the same time;
// one change is finished before the next starts.
let storeLock: Promise<unknown> = Promise.resolve();

function withLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = storeLock.then(fn, fn);
  storeLock = run.catch(() => {});
  return run;
}

/**
 * Take the reminders that are due: each is returned once and marked as fired.
 * Wardyn's scheduler calls this every minute.
 */
export function takeDueReminders(now = Date.now()): Promise<{ id: string; message: string; dueAt: string }[]> {
  return withLock(async () => {
    const store = await loadStore();
    const due = store.reminders.filter((r) => !r.fired && new Date(r.dueAt).getTime() <= now);
    for (const r of due) r.fired = true;
    // Drop fired reminders a day after they were due.
    const kept = store.reminders.filter((r) => !r.fired || new Date(r.dueAt).getTime() > now - 86400000);
    if (due.length > 0 || kept.length !== store.reminders.length) await saveStore({ reminders: kept });
    return due.map((r) => ({ id: r.id, message: r.message, dueAt: r.dueAt }));
  });
}

async function saveStore(store: ReminderStore): Promise<void> {
  await fs.mkdir(path.dirname(STORE_PATH), { recursive: true });
  await fs.writeFile(STORE_PATH, JSON.stringify(store, null, 2), "utf8");
}

/* ────────────────────── duration parser ────────────────────── */

const SECOND = 1000, MINUTE = 60 * SECOND, HOUR = 60 * MINUTE, DAY = 24 * HOUR;
const UNITS: [RegExp, number][] = [
  [/^(s|secs?|seconds?)$/, SECOND],
  [/^(m|mins?|minutes?)$/, MINUTE],
  [/^(h|hrs?|hours?)$/, HOUR],
  [/^(d|days?)$/, DAY],
  [/^(w|wks?|weeks?)$/, 7 * DAY],
];
const MAX_MS = 3650 * DAY;

/**
 * "30m", "1h30m", "1.5 hours", "1 week", "in 2 days and 3 hours"; a plain
 * number is minutes. The whole text must be understood: anything left over
 * gives 0, because a reminder at the wrong time is worse than an error.
 */
export function parseDuration(input: string): number {
  let rest = input.toLowerCase().trim().replace(/^in\s+/, "").replace(/\s+(from now|later)$/, "");
  if (/^\d+(\.\d+)?$/.test(rest)) rest += "m";

  let totalMs = 0;
  while (rest) {
    const part = rest.match(/^(\d*\.?\d+|an?(?=\s))\s*([a-z]+)(?:\s*(?:,|\band\b)\s*(?=[\da.])|\s*)/);
    const unit = part && UNITS.find(([names]) => names.test(part[2]));
    if (!part || !unit) return 0;
    totalMs += (/^an?$/.test(part[1]) ? 1 : Number(part[1])) * unit[1];
    rest = rest.slice(part[0].length);
  }
  return totalMs <= MAX_MS ? Math.round(totalMs) : 0;
}

/* ────────────────────── execute ────────────────────── */

export async function execute(args: any): Promise<string> {
  const { action } = args;

  switch (action) {
    case "set": {
      const { message, dueIn } = args;
      if (!message || typeof message !== "string") {
        return JSON.stringify({ status: "error", error: "message is required" });
      }
      if (!dueIn || typeof dueIn !== "string") {
        return JSON.stringify({ status: "error", error: "dueIn is required (e.g. '30m', '2h', '1d')" });
      }
      const ms = parseDuration(dueIn);
      if (ms <= 0) {
        return JSON.stringify({ status: "error", error: `Could not understand "${dueIn}", so no reminder was set. Use seconds, minutes, hours, days or weeks, for example 30m, 1.5h, 1d, 2w or 3h30m. For months, give the number of days (at most 3650).` });
      }

      const now = new Date();
      const dueAt = new Date(now.getTime() + ms);
      const reminder: Reminder = {
        id: crypto.randomBytes(4).toString("hex"),
        message,
        createdAt: now.toISOString(),
        dueAt: dueAt.toISOString(),
        fired: false,
      };

      await withLock(async () => {
        const store = await loadStore();
        store.reminders.push(reminder);
        await saveStore(store);
      });

      return JSON.stringify({
        status: "ok",
        action: "set",
        id: reminder.id,
        message: reminder.message,
        dueAt: reminder.dueAt,
        dueIn: formatDuration(ms),
        whereItAppears: WHERE_IT_APPEARS,
      });
    }

    case "list": {
      const store = await loadStore();
      const active = store.reminders.filter((r) => !r.fired);
      const now = Date.now();
      const items = active.map((r) => ({
        id: r.id,
        message: r.message,
        dueAt: r.dueAt,
        overdue: new Date(r.dueAt).getTime() < now,
        timeLeft: formatDuration(Math.max(0, new Date(r.dueAt).getTime() - now)),
      }));
      return JSON.stringify({ status: "ok", action: "list", count: items.length, reminders: items });
    }

    case "delete": {
      const { id } = args;
      if (!id) return JSON.stringify({ status: "error", error: "id is required for delete" });
      return withLock(async () => {
        const store = await loadStore();
        const idx = store.reminders.findIndex((r) => r.id === id);
        if (idx < 0) return JSON.stringify({ status: "error", error: `Reminder ${id} not found` });
        store.reminders.splice(idx, 1);
        await saveStore(store);
        return JSON.stringify({ status: "ok", action: "delete", id });
      });
    }

    case "check": {
      return JSON.stringify({ status: "ok", action: "check", due: await takeDueReminders() });
    }

    default:
      return JSON.stringify({ status: "error", error: `Unknown action: ${action}. Use: set, list, delete, check` });
  }
}

/* ────────────────────── helpers ────────────────────── */

function formatDuration(ms: number): string {
  if (ms <= 0) return "now";
  const parts: string[] = [];
  const d = Math.floor(ms / 86400000); if (d) parts.push(`${d}d`);
  const h = Math.floor((ms % 86400000) / 3600000); if (h) parts.push(`${h}h`);
  const m = Math.floor((ms % 3600000) / 60000); if (m) parts.push(`${m}m`);
  if (parts.length === 0) {
    const s = Math.floor(ms / 1000); parts.push(`${s}s`);
  }
  return parts.join(" ");
}
