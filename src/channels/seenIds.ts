/**
 * Ids of messages a chat app has already delivered. Slack, Telegram and the
 * others send a message again when they get no answer in time; each one must be
 * handled once. An id is kept for a full day, counted from when it was seen.
 * The list is in memory: it does not survive a restart.
 */
const KEEP_MS = 24 * 3_600_000;
const MAX_IDS = 50_000;

export class SeenIds {
  // In order of arrival, so the oldest are always at the front.
  private readonly seen = new Map<string, number>();

  constructor(private readonly keepMs = KEEP_MS, private readonly maxIds = MAX_IDS) {}

  /** True the first time an id is given, false for a repeat. No id at all is never a repeat. */
  isNew(id: unknown): boolean {
    if ((typeof id !== "string" && typeof id !== "number") || id === "") return true;
    const key = String(id);
    const now = Date.now();
    const before = this.seen.get(key);
    if (before !== undefined && now - before < this.keepMs) return false;
    this.seen.delete(key); // so that it goes to the back
    for (const [old, at] of this.seen) {
      if (now - at < this.keepMs && this.seen.size < this.maxIds) break;
      this.seen.delete(old);
    }
    this.seen.set(key, now);
    return true;
  }

  get size(): number {
    return this.seen.size;
  }
}
