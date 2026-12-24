/**
 * One turn at a time per session.
 *
 * A turn loads the session, waits for the model, and saves the session. Two
 * turns in one session at the same time (Discord and the web chat share
 * "default") each save their own copy, so the later save drops the other's
 * reply. Turns in one session therefore wait for each other; turns in
 * different sessions do not.
 */
import { AsyncLocalStorage } from "async_hooks";

/**
 * A turn never waits longer than this. A skill that hangs would otherwise
 * block its session until Wardyn is restarted.
 */
const MAX_WAIT_MS = 10 * 60_000;

interface Held { sid: string; active: boolean; parent?: Held }
const held = new AsyncLocalStorage<Held>();

const tails = new Map<string, Promise<void>>();
const waiting = new Map<string, number>();

export interface TurnOptions {
  /** Stop waiting when this aborts (the client left, or Wardyn is stopping). */
  signal?: AbortSignal;
  /** Refuse instead of joining when this many turns already wait. */
  maxWaiting?: number;
  maxWaitMs?: number;
}

export async function inSessionTurn<T>(sid: string, run: () => Promise<T>, opts: TurnOptions = {}): Promise<T> {
  const outer = held.getStore();
  // A turn started from inside this session's own running turn must not wait
  // for it: that would never end.
  for (let h = outer; h; h = h.parent) if (h.active && h.sid === sid) return run();

  const before = tails.get(sid);
  if (before && (waiting.get(sid) ?? 0) >= (opts.maxWaiting ?? Infinity)) {
    throw new Error("Skipped: earlier runs in this session have not finished yet.");
  }

  let release!: () => void;
  const mine = new Promise<void>(resolve => { release = resolve; });
  const tail = (before ?? Promise.resolve()).then(() => mine);
  tails.set(sid, tail);
  void tail.then(() => { if (tails.get(sid) === tail) tails.delete(sid); });

  const slot: Held = { sid, active: true, parent: outer };
  try {
    if (before) {
      waiting.set(sid, (waiting.get(sid) ?? 0) + 1);
      try {
        await waitFor(before, sid, opts);
      } finally {
        const left = (waiting.get(sid) ?? 1) - 1;
        if (left > 0) waiting.set(sid, left); else waiting.delete(sid);
      }
    }
    return await held.run(slot, run);
  } finally {
    slot.active = false;
    release();
  }
}

function waitFor(before: Promise<void>, sid: string, { signal, maxWaitMs = MAX_WAIT_MS }: TurnOptions): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const done = (end: () => void) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      end();
    };
    const onAbort = () => done(() => {
      const err = new Error(`agent loop cancelled: ${(signal!.reason as Error)?.message ?? "aborted"}`);
      err.name = "AgentAbortError";
      reject(err);
    });
    const timer = setTimeout(() => {
      console.warn(`[agent] a turn in session "${sid}" has run for over ${Math.round(maxWaitMs / 60_000)} minutes; the next one starts without waiting for it.`);
      done(resolve);
    }, maxWaitMs);
    if (signal?.aborted) return onAbort();
    signal?.addEventListener("abort", onAbort, { once: true });
    void before.then(() => done(resolve));
  });
}
